package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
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
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/glaslos/tlsh"
)

const (
	maxScanBodyBytes = 16 << 10
	maxPathBytes     = 4096
	maxHashBytes     = 128 << 20 // 超过 128 MiB 跳过哈希，仍扫描
	maxSignatureLen  = 256
	maxDetailLen     = 2000
	scannerVersion   = "avscanner/1.0"
	maxEventIDBytes  = 256 // 与平台 av.Parse 的 eventId 上限一致
	reportTimeout    = 15 * time.Second
)

type assetInfo struct {
	Hostname string `json:"hostname,omitempty"`
	IP       string `json:"ip,omitempty"`
}

type fileInfo struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256,omitempty"`
	SHA1   string `json:"sha1,omitempty"`
	MD5    string `json:"md5,omitempty"`
	TLSH   string `json:"tlsh,omitempty"`
	Size   int64  `json:"size"`
}

type scanEvent struct {
	EventID   string     `json:"eventId"`
	Timestamp string     `json:"timestamp"`
	Engine    string     `json:"engine"`
	Verdict   string     `json:"verdict"`
	Signature string     `json:"signature"`
	File      fileInfo   `json:"file"`
	Asset     *assetInfo `json:"asset,omitempty"`
	Scanner   string     `json:"scanner"`
	Detail    string     `json:"detail"`
}

type scanRequest struct {
	Path   string     `json:"path"`
	Asset  *assetInfo `json:"asset"`
	Report *bool      `json:"report"`
}

// engineResult 单个扫描器的执行结果。
type engineResult struct {
	engine    string
	ran       bool
	verdict   string // malicious / suspicious / clean / error
	signature string
	detail    string
}

type scanResponse struct {
	Event        scanEvent `json:"event"`
	Reported     bool      `json:"reported"`
	ReportStatus string    `json:"reportStatus"`
	ReportError  string    `json:"reportError,omitempty"`
	HashSkipped  bool      `json:"hashSkipped,omitempty"`
}

// validateScanPath 校验被扫描路径：绝对、规范、无 NUL/换行、长度上限，且不落在伪文件系统或运行时目录。
func validateScanPath(p string) error {
	if p == "" {
		return errors.New("path 必填")
	}
	if len(p) > maxPathBytes {
		return fmt.Errorf("path 超过 %d 字节", maxPathBytes)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return errors.New("path 不能包含 NUL 或换行")
	}
	if !strings.HasPrefix(p, "/") || filepath.IsAbs(p) != true {
		return errors.New("path 必须是绝对路径")
	}
	if path.Clean(p) != p {
		return errors.New("path 必须是规范路径（无 ..、重复斜杠或末尾斜杠）")
	}
	for _, prefix := range []string{"/proc", "/sys", "/dev", "/run"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return fmt.Errorf("path 不能位于 %s 下", prefix)
		}
	}
	return nil
}

// inspectPath 检查路径指向普通文件（lstat，拒绝目录与符号链接）。
func inspectPath(p string) (os.FileInfo, error) {
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("文件不存在")
		}
		return nil, fmt.Errorf("读取文件信息失败: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("路径是符号链接，请给出目标文件的规范路径")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("路径不是普通文件")
	}
	return info, nil
}

// hashFile 流式计算 SHA-256 与 TLSH（不整文件读入内存）；文件大于 128 MiB 时跳过并返回 skipped=true。
func hashFile(p string, size int64) (sum, fuzzy string, skipped bool, err error) {
	if size > maxHashBytes {
		return "", "", true, nil
	}
	f, err := os.Open(p)
	if err != nil {
		return "", "", false, err
	}
	defer f.Close()
	sh := sha256.New()
	th := tlsh.New()
	buf := make([]byte, 64<<10)
	var total int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxHashBytes {
				return "", "", true, nil
			}
			_, _ = sh.Write(buf[:n])
			_, _ = th.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "", "", false, rerr
		}
	}
	sum = hex.EncodeToString(sh.Sum(nil))
	// TLSH 至少需要 50 字节且分桶足够分散；Sum 退化时返回 32 字节零值，成功为 35 字节（70 位 hex）
	if total >= 50 {
		if b := th.Sum(nil); len(b) == 35 {
			if s := strings.ToLower(hex.EncodeToString(b)); len(s) == 70 && s != strings.Repeat("0", 70) {
				fuzzy = s
			}
		}
	}
	return sum, fuzzy, false, nil
}

// runWithTimeout 在限定时间内运行子命令，超时或取消时由 CommandContext 杀掉子进程。
func runWithTimeout(ctx context.Context, timeout time.Duration, bin string, args ...string) (stdout, stderr string, exitCode int, err error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, bin, args...)
	var outBuf, errBuf bytes.Buffer
	outLim := &limitedBuf{b: &outBuf, n: 1 << 20}
	errLim := &limitedBuf{b: &errBuf, n: 64 << 10}
	cmd.Stdout = outLim
	cmd.Stderr = errLim
	waitErr := cmd.Run()
	if waitErr == nil {
		return outBuf.String(), errBuf.String(), 0, nil
	}
	var ee *exec.ExitError
	if errors.As(waitErr, &ee) {
		return outBuf.String(), errBuf.String(), ee.ExitCode(), nil
	}
	if runCtx.Err() == context.DeadlineExceeded {
		return outBuf.String(), errBuf.String(), -1, errors.New("执行超时")
	}
	return outBuf.String(), errBuf.String(), -1, waitErr
}

// limitedBuf 只保留前 n 字节，避免异常输出撑爆内存。
type limitedBuf struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuf) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}

// parseClamSignature 从 clamdscan 输出行解析签名：最后一个冒号后、去掉尾部 " FOUND"。
func parseClamSignature(line string) string {
	line = strings.TrimSpace(line)
	idx := strings.LastIndex(line, ":")
	if idx < 0 || idx+1 >= len(line) {
		return ""
	}
	sig := strings.TrimSpace(line[idx+1:])
	sig = strings.TrimSuffix(sig, " FOUND")
	sig = strings.TrimSpace(sig)
	return truncate(sig, maxSignatureLen)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := s[:max]
	// 按字节截断后回退到合法 UTF-8 字符边界
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

// runClamd 执行 clamdscan --no-summary <path>，退出码 0 clean / 1 malicious / 2 error。
func (a *app) runClamd(ctx context.Context, p string) engineResult {
	res := engineResult{engine: "clamav"}
	bin, err := exec.LookPath(a.cfg.clamdscan)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			res.detail = "未找到 clamdscan，已跳过 ClamAV"
			return res
		}
		res.detail = "定位 clamdscan 失败: " + err.Error()
		return res
	}
	res.ran = true
	stdout, stderr, code, err := runWithTimeout(ctx, a.cfg.scanTimeout, bin, "--no-summary", p)
	if err != nil {
		res.verdict = "error"
		res.detail = "clamdscan 执行失败: " + err.Error()
		return res
	}
	switch code {
	case 0:
		res.verdict = "clean"
		res.detail = "clean"
	case 1:
		sig := ""
		for _, line := range strings.Split(stdout, "\n") {
			if s := parseClamSignatureLine(line); s != "" {
				sig = s
				break
			}
		}
		if sig == "" {
			sig = "unknown"
		}
		res.verdict = "malicious"
		res.signature = sig
		res.detail = "命中 " + sig
	case 2:
		res.verdict = "error"
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		res.detail = "clamdscan 错误: " + truncate(msg, 300)
	default:
		res.verdict = "error"
		res.detail = fmt.Sprintf("clamdscan 退出码 %d", code)
	}
	return res
}

// parseClamSignatureLine 仅解析以 " FOUND" 结尾的结果行。
func parseClamSignatureLine(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasSuffix(line, " FOUND") {
		return ""
	}
	return parseClamSignature(line)
}

// yaraDirs 返回存在的非空规则目录（平台自定义优先，其次上游目录）。
func (a *app) yaraDirs() []string {
	var dirs []string
	for _, d := range []string{filepath.Join(a.cfg.rulesDir, "yara"), a.cfg.yaraRulesDir} {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".yar") {
				dirs = append(dirs, d)
				break
			}
		}
	}
	return dirs
}

// runYara 执行 yara -w <dirs...> <path>，退出码 0 命中（malicious）、1 clean、2 error。
func (a *app) runYara(ctx context.Context, p string) engineResult {
	res := engineResult{engine: "yara"}
	bin, err := exec.LookPath(a.cfg.yara)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			res.detail = "未找到 yara，已跳过 YARA"
			return res
		}
		res.detail = "定位 yara 失败: " + err.Error()
		return res
	}
	dirs := a.yaraDirs()
	if len(dirs) == 0 {
		res.detail = "YARA 规则目录为空，已跳过 YARA"
		return res
	}
	res.ran = true
	args := append([]string{"-w"}, dirs...)
	args = append(args, p)
	stdout, stderr, code, err := runWithTimeout(ctx, a.cfg.scanTimeout, bin, args...)
	if err != nil {
		res.verdict = "error"
		res.detail = "yara 执行失败: " + err.Error()
		return res
	}
	switch code {
	case 0:
		var names []string
		seen := map[string]bool{}
		for _, line := range strings.Split(stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			name := fields[0]
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			names = []string{"yara-match"}
		}
		res.verdict = "malicious"
		res.signature = truncate(strings.Join(names, ","), maxSignatureLen)
		res.detail = "命中 " + truncate(strings.Join(names, ","), 300)
	case 1:
		res.verdict = "clean"
		res.detail = "clean"
	case 2:
		res.verdict = "error"
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		res.detail = "yara 错误: " + truncate(msg, 300)
	default:
		res.verdict = "error"
		res.detail = fmt.Sprintf("yara 退出码 %d", code)
	}
	return res
}

// combine 汇总扫描结果：verdict 优先级 malicious > suspicious > clean；没有可用扫描器为 unknown。
func combine(results []engineResult) (engine, verdict, signature, detail string) {
	parts := make([]string, 0, len(results))
	hasClean, hasAny := false, false
	chosenEngine, chosenVerdict, chosenSig := "", "", ""
	priority := map[string]int{"malicious": 3, "suspicious": 2, "clean": 1}
	best := 0
	for _, r := range results {
		if r.ran && r.verdict != "error" {
			hasAny = true
		}
		if r.detail != "" {
			parts = append(parts, r.engine+": "+r.detail)
		}
		if r.verdict == "clean" {
			hasClean = true
		}
		p := priority[r.verdict]
		if p > best {
			best = p
			chosenEngine = r.engine
			chosenVerdict = r.verdict
			chosenSig = r.signature
		}
	}
	switch {
	case best == 3:
		verdict = "malicious"
	case best == 2:
		verdict = "suspicious"
	case best == 1:
		verdict = "clean"
	default:
		verdict = "unknown"
	}
	if chosenEngine == "" {
		// 没有命中也没有 clean 结果时（无扫描器或全部出错），事件主引擎记为 none
		chosenEngine = "none"
		if chosenVerdict == "" {
			chosenVerdict = verdict
		}
	}
	if verdict == "clean" && hasClean {
		// 全部 clean 时若 clamav 有 clean 结果优先用 clamav
		for _, r := range results {
			if r.verdict == "clean" && r.engine == "clamav" {
				chosenEngine = "clamav"
				break
			}
		}
	}
	if !hasAny {
		verdict = "unknown"
	}
	detail = truncate(strings.Join(parts, "; "), maxDetailLen)
	return chosenEngine, verdict, chosenSig, detail
}

// scanHandler 处理 POST /scan：Bearer AV_KEY 鉴权、校验路径、扫描、可选上报。
func (a *app) scanHandler(w http.ResponseWriter, r *http.Request) {
	if a.cfg.key == "" {
		writeError(w, http.StatusServiceUnavailable, "AV_KEY 未配置，/scan 不可用")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || subtle.ConstantTimeCompare([]byte(token), []byte(a.cfg.key)) != 1 {
		writeError(w, http.StatusUnauthorized, "AV_KEY 无效")
		return
	}
	var req scanRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxScanBodyBytes))
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "请求 JSON 无效或超过 16 KiB")
		return
	}
	if err := validateScanPath(req.Path); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	info, err := inspectPath(req.Path)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	select {
	case a.scanSem <- struct{}{}:
		defer func() { <-a.scanSem }()
	default:
		writeError(w, http.StatusServiceUnavailable, "扫描并发已满，请稍后重试")
		return
	}
	report := true
	if req.Report != nil {
		report = *req.Report
	}

	sum, fuzzy, skipped, err := hashFile(req.Path, info.Size())
	if err != nil {
		writeError(w, http.StatusBadRequest, "读取文件计算哈希失败: "+err.Error())
		return
	}

	results := []engineResult{a.runClamd(r.Context(), req.Path), a.runYara(r.Context(), req.Path)}
	engine, verdict, signature, detail := combine(results)
	if skipped {
		detail = truncate("文件超过 128 MiB，已跳过哈希; "+detail, maxDetailLen)
	}

	now := time.Now().UTC()
	eventID := buildEventID(a.cfg.eventIDPrefix, sum, req.Path, verdict, signature, now)
	ev := scanEvent{
		EventID:   eventID,
		Timestamp: now.Format(time.RFC3339Nano),
		Engine:    engine,
		Verdict:   verdict,
		Signature: signature,
		File: fileInfo{
			Path:   req.Path,
			SHA256: sum,
			TLSH:   fuzzy,
			Size:   info.Size(),
		},
		Scanner: scannerVersion,
		Detail:  detail,
	}
	if req.Asset != nil && (req.Asset.Hostname != "" || req.Asset.IP != "") {
		asset := assetInfo{Hostname: truncate(strings.TrimSpace(req.Asset.Hostname), 253), IP: strings.TrimSpace(req.Asset.IP)}
		ev.Asset = &asset
	}

	resp := scanResponse{Event: ev, HashSkipped: skipped}
	switch {
	case !report:
		resp.ReportStatus = "skipped"
	case verdict == "unknown":
		// 平台只接受 malicious / suspicious / clean；unknown 表示没有可用扫描器，不上报以免伪造结论
		resp.ReportStatus = "skipped"
		resp.ReportError = "无可用扫描器，unknown 结论不上报"
	default:
		status, rerr := a.reportEvent(r.Context(), ev)
		resp.ReportStatus = status
		resp.Reported = status == "accepted"
		resp.ReportError = rerr
	}
	slog.Info("文件扫描完成", "path", req.Path, "verdict", verdict, "engine", engine,
		"sha256", sum, "reported", resp.Reported, "report_status", resp.ReportStatus)
	writeJSON(w, http.StatusOK, resp)
}

// buildEventID 构造 eventId：前缀:哈希(或 nohash):结论:签名摘要(或 nosig):时间戳:路径。
// 同一事件重传（eventId 不变）幂等；同一文件重扫、结论/签名变化或扫描时间不同都会得到新的 ID，
// 与 events 分区表主键 (id, ts) 语义一致。平台要求 ≤256 字节，超长时路径改用摘要，仍保持确定性。
func buildEventID(prefix, sum, p, verdict, signature string, ts time.Time) string {
	hash := sum
	if hash == "" {
		hash = "nohash"
	}
	sig := "nosig"
	if signature != "" {
		d := sha256.Sum256([]byte(signature))
		sig = hex.EncodeToString(d[:8])
	}
	base := prefix + ":" + hash + ":" + verdict + ":" + sig + ":" + ts.UTC().Format(time.RFC3339Nano) + ":"
	id := base + p
	if len(id) <= maxEventIDBytes {
		return id
	}
	digest := sha256.Sum256([]byte(p))
	return base + hex.EncodeToString(digest[:8])
}

// reportEvent 上报 AV 事件；仅 202 视为成功，失败返回可读错误供调用方重试。
func (a *app) reportEvent(ctx context.Context, ev scanEvent) (status, errMsg string) {
	body, err := json.Marshal(ev)
	if err != nil {
		return "failed", "序列化事件失败: " + err.Error()
	}
	reqCtx, cancel := context.WithTimeout(ctx, reportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, a.cfg.openxdrURL+"/api/integration/v1/av/events", bytes.NewReader(body))
	if err != nil {
		return "failed", "构造上报请求失败: " + err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.client.Do(req)
	if err != nil {
		return "failed", "上报平台失败: " + err.Error()
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusAccepted {
		return "accepted", ""
	}
	msg := strings.TrimSpace(string(respBody))
	if msg == "" {
		return "failed", fmt.Sprintf("平台返回 HTTP %d", resp.StatusCode)
	}
	return "failed", fmt.Sprintf("平台返回 HTTP %d: %s", resp.StatusCode, truncate(msg, 500))
}
