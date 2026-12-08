// sandboxd 沙箱守护进程：独占 Docker，按平台请求为每轮 Pi 会话起一个隔离容器，
// 把请求体接到容器 stdin、容器 stdout 接到响应体，组成一条全双工 JSONL 流（协议与平台 runner.mjs 相同）。
// 平台断开、超时或会话结束即删除容器。只认共享密钥；TLS 证书与私钥要么都配、要么都不配。
//
// 它不知道平台的任何凭据，也不解析流里的内容：权限、审批与审计都在平台一侧完成。
package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

type config struct {
	addr, key, cert, tlsKey   string
	docker, image, network    string
	memory, cpus, pids, tmpfs string
	maxRuns                   int
	maxRun                    time.Duration
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func load() (config, error) {
	c := config{
		addr: getenv("SANDBOXD_ADDR", ":8090"), key: os.Getenv("SANDBOXD_KEY"),
		cert: os.Getenv("SANDBOXD_TLS_CERT"), tlsKey: os.Getenv("SANDBOXD_TLS_KEY"),
		docker: getenv("DOCKER", "docker"), image: getenv("SANDBOX_IMAGE", "openxdr-pi-sandbox:latest"),
		network: getenv("SANDBOX_NETWORK", "openxdr-sandbox"),
		memory:  getenv("SANDBOX_MEMORY", "1g"), cpus: getenv("SANDBOX_CPUS", "1.5"), pids: getenv("SANDBOX_PIDS", "256"),
		tmpfs: getenv("SANDBOX_WORK_SIZE", "512m"),
	}
	if len(c.key) < 32 {
		return c, errors.New("SANDBOXD_KEY 必须配置且不少于 32 个字符")
	}
	if (c.cert == "") != (c.tlsKey == "") {
		return c, errors.New("SANDBOXD_TLS_CERT 与 SANDBOXD_TLS_KEY 必须同时配置")
	}
	var err error
	if c.maxRuns, err = strconv.Atoi(getenv("SANDBOX_MAX_RUNS", "4")); err != nil || c.maxRuns < 1 {
		return c, errors.New("SANDBOX_MAX_RUNS 必须是正整数")
	}
	minutes, err := strconv.Atoi(getenv("SANDBOX_MAX_MINUTES", "60"))
	if err != nil || minutes < 1 {
		return c, errors.New("SANDBOX_MAX_MINUTES 必须是正整数")
	}
	c.maxRun = time.Duration(minutes) * time.Minute
	return c, nil
}

// args 容器限制：只读根文件系统、写目录走 tmpfs、去掉全部能力、禁止提权、限内存 CPU 进程数；
// 网络用专用网桥，出口只放行模型端点由宿主防火墙负责。代理变量清空：Docker 会把宿主代理注入容器
func (c config) args(name string) []string {
	return []string{"run", "-i", "--rm", "--name", name, "--network", c.network,
		"--read-only", "--tmpfs", "/tmp:size=256m,noexec,nosuid,nodev", "--tmpfs", "/home/agent:size=" + c.tmpfs + ",uid=10010,gid=10010,noexec,nosuid,nodev",
		"--memory", c.memory, "--memory-swap", c.memory, "--cpus", c.cpus, "--pids-limit", c.pids,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10010:10010",
		"-e", "HTTP_PROXY=", "-e", "HTTPS_PROXY=", "-e", "http_proxy=", "-e", "https_proxy=", "-e", "ALL_PROXY=", "-e", "all_proxy=",
		c.image}
}

// execArgs 反转后的离线一次性工具执行容器参数：
// 固定使用 --network none 完全断网、零凭据进入容器、只读根文件系统、工作目录 tmpfs，
// 仅作为 Solaris 宿主的按需隔离计算/解析工具执行。
func (c config) execArgs(name, cmd, filesTarB64 string) []string {
	args := []string{"run", "-i", "--rm", "--name", name, "--network", "none",
		"--read-only", "--tmpfs", "/tmp:size=256m,noexec,nosuid,nodev", "--tmpfs", "/home/agent:size=" + c.tmpfs + ",uid=10010,gid=10010,noexec,nosuid,nodev",
		"--workdir", "/home/agent",
		"--memory", c.memory, "--memory-swap", c.memory, "--cpus", c.cpus, "--pids-limit", c.pids,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--user", "10010:10010",
		"-e", "HTTP_PROXY=", "-e", "HTTPS_PROXY=", "-e", "http_proxy=", "-e", "https_proxy=", "-e", "ALL_PROXY=", "-e", "all_proxy=",
		"--entrypoint", "/bin/sh",
	}
	if filesTarB64 != "" {
		args = append(args, "-e", "SANDBOX_FILES_TAR_B64="+filesTarB64, "-e", "SANDBOX_CMD="+cmd, c.image, "-c",
			`printf '%s' "$SANDBOX_FILES_TAR_B64" | base64 -d | tar -xf - -C /home/agent && unset SANDBOX_FILES_TAR_B64 && exec /bin/sh -c "$SANDBOX_CMD"`)
		return args
	}
	return append(args, c.image, "-c", cmd)
}

type execRequest struct {
	Cmd            string            `json:"cmd"`
	TimeoutSeconds int               `json:"timeout_seconds"`
	Stdin          string            `json:"stdin"`
	Files          map[string]string `json:"files"`
}

type execResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
}

const (
	maxExecBodyBytes   = 2 << 20
	maxExecCmdBytes    = 32 << 10
	maxExecFilesCount  = 16
	maxExecFilesBytes  = 64 << 10
	maxExecOutputBytes = 64 << 10
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 120 * time.Second
)

func packExecFiles(files map[string]string) (string, error) {
	if len(files) == 0 {
		return "", nil
	}
	if len(files) > maxExecFilesCount {
		return "", fmt.Errorf("files 最多允许 %d 个", maxExecFilesCount)
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	total := 0
	for rawPath, content := range files {
		clean := path.Clean(strings.ReplaceAll(rawPath, "\\", "/"))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "\x00") {
			return "", fmt.Errorf("非法沙箱文件路径 %q", rawPath)
		}
		total += len(content)
		if total > maxExecFilesBytes {
			return "", fmt.Errorf("files 总大小超过 %d 字节上限", maxExecFilesBytes)
		}
		hdr := &tar.Header{
			Name: clean,
			Mode: 0o600,
			Size: int64(len(content)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return "", err
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// execHandler 反转后的按需离线工具执行接口：容器全程 --network=none、无任何模型或平台凭据，
// 执行单条离线命令后立即回收容器并返回有界 JSON 回执。
func execHandler(c config, slots chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(c.key)) != 1 {
			http.Error(w, "密钥无效", http.StatusUnauthorized)
			return
		}
		var req execRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxExecBodyBytes))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "请求 JSON 无效", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.Cmd) == "" || len(req.Cmd) > maxExecCmdBytes {
			http.Error(w, "cmd 必填且不得超过 32 KiB", http.StatusBadRequest)
			return
		}
		filesB64, err := packExecFiles(req.Files)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "沙箱并发已满", http.StatusServiceUnavailable)
			return
		}

		timeout := defaultExecTimeout
		if req.TimeoutSeconds > 0 {
			timeout = min(time.Duration(req.TimeoutSeconds)*time.Second, maxExecTimeout)
		}
		if c.maxRun > 0 && timeout > c.maxRun {
			timeout = c.maxRun
		}

		buf := make([]byte, 8)
		_, _ = rand.Read(buf)
		name := "openxdr-sbx-exec-" + hex.EncodeToString(buf)
		ctx, cancel := context.WithTimeout(r.Context(), timeout)
		defer cancel()

		cmd := exec.Command(c.docker, c.execArgs(name, req.Cmd, filesB64)...)
		cmd.Stdin = strings.NewReader(req.Stdin)
		var stdout, stderr strings.Builder
		outLim := &limited{b: &stdout, n: maxExecOutputBytes}
		errLim := &limited{b: &stderr, n: maxExecOutputBytes}
		cmd.Stdout = outLim
		cmd.Stderr = errLim

		started := time.Now()
		if err := cmd.Start(); err != nil {
			slog.Error("启动离线沙箱执行失败", "err", err)
			http.Error(w, "启动沙箱失败", http.StatusInternalServerError)
			return
		}

		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				for attempt := 0; attempt < 5; attempt++ {
					rmCtx, rmCancel := context.WithTimeout(context.Background(), 5*time.Second)
					rmErr := exec.CommandContext(rmCtx, c.docker, "rm", "-f", name).Run()
					rmCancel()
					if rmErr == nil {
						break
					}
					select {
					case <-done:
						return
					case <-time.After(300 * time.Millisecond):
					}
				}
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			case <-done:
			}
		}()

		waitErr := cmd.Wait()
		close(done)

		exitCode := 0
		if waitErr != nil {
			var ee *exec.ExitError
			if ctx.Err() != nil {
				exitCode = 124
				if stderr.Len() == 0 {
					stderr.WriteString("沙箱命令执行超时或已取消")
				}
			} else if errors.As(waitErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				exitCode = 1
			}
		}

		resp := execResponse{
			ExitCode:   exitCode,
			Stdout:     stdout.String(),
			Stderr:     stderr.String(),
			Truncated:  outLim.truncated || errLim.truncated,
			DurationMS: time.Since(started).Milliseconds(),
		}
		slog.Info("离线沙箱执行结束", "name", name, "exit_code", exitCode, "ms", resp.DurationMS, "truncated", resp.Truncated)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

// flushWriter 容器每写一段就推给平台，JSONL 事件不能攒在缓冲里。
// 响应头在 Start 成功后才写，首写前等 ready 关闭，避免拷贝协程与处理函数同时碰 ResponseWriter
type flushWriter struct {
	w     io.Writer
	rc    *http.ResponseController
	ready <-chan struct{}
}

func (f flushWriter) Write(p []byte) (int, error) {
	<-f.ready
	n, err := f.w.Write(p)
	if err == nil {
		err = f.rc.Flush()
	}
	return n, err
}

func runHandler(c config, slots chan struct{}) http.Handler {
	if slots == nil {
		slots = make(chan struct{}, max(1, c.maxRuns))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 一进来就开全双工：否则拒绝时不读请求体，Go 会先等着把请求体读完再回错误，而平台在等回应才开始写，两边卡死
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex() // HTTP/1.1 需要显式开启；HTTP/2 本身就是全双工
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(c.key)) != 1 {
			http.Error(w, "密钥无效", http.StatusUnauthorized)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "沙箱并发已满", http.StatusServiceUnavailable)
			return
		}
		buf := make([]byte, 8)
		_, _ = rand.Read(buf)
		name := "openxdr-sbx-" + hex.EncodeToString(buf)
		ctx, cancel := context.WithTimeout(r.Context(), c.maxRun)
		defer cancel()

		cmd := exec.Command(c.docker, c.args(name)...)
		// 请求体自己拷进 stdin 管道，不交给 exec：卡在读请求体上的拷贝协程连 WaitDelay 都打断不了，
		// 交给 exec 会让 Wait 永远等下去。容器退出后 Wait 关管道，处理函数返回时请求体随之关闭，协程自然退出
		stdin, err := cmd.StdinPipe()
		if err != nil {
			slog.Error("创建沙箱输入管道失败", "err", err)
			return
		}
		go func() {
			_, _ = io.Copy(stdin, r.Body)
			_ = stdin.Close()
		}()
		headerSent := make(chan struct{})
		cmd.Stdout = flushWriter{w, rc, headerSent}
		var stderr strings.Builder
		cmd.Stderr = &limited{b: &stderr, n: 4096}
		started := time.Now()
		if err := cmd.Start(); err != nil {
			slog.Error("启动沙箱失败", "err", err)
			http.Error(w, "启动沙箱失败", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_ = rc.Flush()
		close(headerSent)
		// 平台断开或超时：docker CLI 被杀不会带走容器，必须显式删除；
		// 若取消发生在容器名尚未注册的极短窗口内，重试 rm -f 并兜底杀掉 CLI，避免孤儿容器与槽位泄漏
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				for attempt := 0; attempt < 5; attempt++ {
					rmCtx, rmCancel := context.WithTimeout(context.Background(), 5*time.Second)
					rmErr := exec.CommandContext(rmCtx, c.docker, "rm", "-f", name).Run()
					rmCancel()
					if rmErr == nil {
						break
					}
					select {
					case <-done:
						return
					case <-time.After(300 * time.Millisecond):
					}
				}
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			case <-done:
			}
		}()
		err = cmd.Wait()
		close(done)
		slog.Info("沙箱结束", "name", name, "seconds", int(time.Since(started).Seconds()), "err", err, "stderr", stderr.String(), "canceled", ctx.Err() != nil)
	})
}

// limited 只留开头一段输出，超出标记 truncated，不让异常输出撑爆内存或日志
type limited struct {
	b         *strings.Builder
	n         int
	truncated bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
			l.truncated = true
		} else {
			l.b.Write(p)
		}
	} else if len(p) > 0 {
		l.truncated = true
	}
	return len(p), nil
}

func main() {
	c, err := load()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	slots := make(chan struct{}, c.maxRuns)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.Handle("POST /run", runHandler(c, slots))
	mux.Handle("POST /exec", execHandler(c, slots))
	srv := &http.Server{Addr: c.addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	slog.Info("sandboxd 启动", "addr", c.addr, "image", c.image, "network", c.network, "max_runs", c.maxRuns, "tls", c.cert != "")
	if c.cert == "" {
		slog.Warn("sandboxd 未启用 TLS，平台与沙箱之间为明文，仅适合本机或受信网络调试")
		err = srv.ListenAndServe()
	} else {
		err = srv.ListenAndServeTLS(c.cert, c.tlsKey)
	}
	slog.Error("sandboxd 退出", "err", err)
	os.Exit(1)
}
