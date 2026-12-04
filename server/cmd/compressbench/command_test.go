package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"openxdr/server/pb"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "--compressbench-child" {
		os.Args = os.Args[1:]
		main()
		return
	}
	os.Exit(m.Run())
}

func benchCommand(t *testing.T, status int, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], append([]string{"--compressbench-child"}, args...)...)
	out, err := cmd.CombinedOutput()
	if err == nil && status == 0 {
		return string(out)
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == status {
		return string(out)
	}
	t.Fatalf("期望退出码 %d，实际 %v：%s", status, err, out)
	return ""
}

func benchInput(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "events.ndjson")
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompressbenchReports(t *testing.T) {
	const agent = `{"activity_id":1}`
	const sensor = `{"connection_info":{"protocol_num":17},"query":{"hostname":"dns.example"}}`
	for _, tc := range []struct {
		name, source, line string
		message            proto.Message
	}{
		{"采集端文件", "agent", agent, &pb.AgentEvent{RawJson: agent}},
		{"探针文件", "sensor", sensor, &pb.FlowRecord{Protocol: 17, DnsQuery: "dns.example"}},
		{"合成采集端", "agent", "", nil}, {"合成探针", "sensor", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.csv")
			args := []string{"-source", tc.source, "-batch", "2,4,2", "-out", path}
			if tc.message != nil {
				// 三条记录，首尾空白和 CRLF 不计入原始事件字节。
				input := benchInput(t, strings.Repeat("  "+tc.line+" \r\n", 3))
				args = append(args, "-input", input, "-n", "0")
			} else {
				args = append(args, "-n", "3", "-seed", "7")
			}
			out := benchCommand(t, 0, args...)
			f, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			csvRows, err := csv.NewReader(f).ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			headers := strings.Fields("source representation batch_events codec batches uncompressed_bytes compressed_bytes ratio compress_mbps decompress_mbps lossless")
			if len(csvRows) == 0 || !slices.Equal(csvRows[0], headers) {
				t.Fatalf("CSV 表头 %v", csvRows)
			}
			lines := strings.Split(strings.TrimSpace(out), "\n")
			reps := []string{"protobuf"}
			if tc.source == "agent" {
				reps = []string{"raw_json", "protobuf"}
			}
			codecs := []string{"none", "gzip", "zstd-1", "zstd-3", "lz4"}
			if len(csvRows) != 1+2*len(reps)*len(codecs) {
				t.Fatalf("CSV 行数 %d", len(csvRows))
			}
			// 测试二进制在覆盖率模式下可能额外输出诊断；定位真实表头。
			start := slices.IndexFunc(lines, func(s string) bool { return slices.Equal(strings.Fields(s), headers) })
			if start < 0 || len(lines)-start < len(csvRows) {
				t.Fatalf("终端表格不完整：%s", out)
			}
			i := 1
			for _, size := range []int{2, 4} {
				batches := (3 + size - 1) / size
				for _, rep := range reps {
					for _, codec := range codecs {
						r := csvRows[i]
						if !slices.Equal(r[:5], []string{tc.source, rep, strconv.Itoa(size), codec, strconv.Itoa(batches)}) || r[10] != "true" || !slices.Equal(strings.Fields(lines[start+i]), r) {
							t.Fatalf("第 %d 行终端或 CSV 数据错误：%v", i, r)
						}
						wantBytes := 0
						if tc.message != nil {
							wantBytes = 3 * (protowire.SizeTag(1) + protowire.SizeBytes(proto.Size(tc.message)))
							if rep == "raw_json" {
								wantBytes = 3*len(tc.line) + 3 - batches
							}
						}
						checkReportBytes(t, r, wantBytes)
						i++
					}
				}
			}
		})
	}
}

func checkReportBytes(t *testing.T, r []string, wantRaw int) {
	t.Helper()
	raw, err := strconv.Atoi(r[5])
	if err != nil || raw <= 0 || (wantRaw > 0 && raw != wantRaw) {
		t.Fatalf("原始字节 %q，期望正数或给定的 %d", r[5], wantRaw)
	}
	zipped, err := strconv.Atoi(r[6])
	if err != nil || zipped <= 0 {
		t.Fatalf("压缩字节 %q", r[6])
	}
	if r[7] != fmt.Sprintf("%.4f", float64(raw)/float64(zipped)) || (r[3] == "none" && raw != zipped) {
		t.Errorf("压缩比与字节数不符：%v", r)
	}
}

func TestCompressbenchDiagnostics(t *testing.T) {
	badDir := filepath.Join(t.TempDir(), "missing")
	for _, tc := range []struct {
		name   string
		args   []string
		status int
		want   string
	}{
		{"帮助", []string{"-h"}, 0, "指标口径"},
		{"多余位置参数", []string{"extra"}, 2, "不接受位置参数: extra"},
		{"无效来源", []string{"-source", "other"}, 1, "--source 只能是"},
		{"无效分批", []string{"-batch", "1,,2"}, 1, "--batch 里有空项"},
		{"空合成采集端", []string{"-n", "0"}, 1, "合成事件数必须大于 0"},
		{"空合成探针", []string{"-source", "sensor", "-n", "-1"}, 1, "合成事件数必须大于 0"},
		{"输入路径不存在", []string{"-input", badDir}, 1, badDir},
		{"写入路径不存在", []string{"-n", "1", "-out", filepath.Join(badDir, "report.csv")}, 1, "创建 " + badDir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if out := benchCommand(t, tc.status, tc.args...); !strings.Contains(out, tc.want) {
				t.Fatalf("缺少诊断 %q：%s", tc.want, out)
			}
		})
	}
}

func TestMeasurementRejectsUnusableBatches(t *testing.T) {
	for _, tc := range []struct {
		name    string
		batches [][]byte
		codecs  []string
		want    string
	}{
		{"无批次", nil, []string{"none"}, "没有可测量的批次"},
		{"所有批次为空", [][]byte{{}, {}}, []string{"gzip"}, "未压缩表示是 0 字节"},
		{"部分算法无法识别", [][]byte{[]byte("fixture")}, []string{"none", "unknown"}, "codec=unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := measureBatches("agent", "raw_json", 1, tc.batches, tc.codecs)
			if err == nil || !strings.Contains(err.Error(), tc.want) || rows != nil {
				t.Fatalf("无效测量返回 %v, %v", rows, err)
			}
		})
	}
}

func TestReportPropagatesClosedWriter(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "table")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := printTable(f, []row{{Source: "agent", Codec: "none"}}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("输出失败未保留原因：%v", err)
	}
}

func TestMarshalReportsInvalidEventIndex(t *testing.T) {
	payloads, err := marshalMessages([]*pb.AgentEvent{{Username: "operator"}, {Username: string([]byte{0xff})}})
	if err == nil || !strings.Contains(err.Error(), "第 2 条事件") || payloads != nil {
		t.Fatalf("部分序列化失败：%v, %v", payloads, err)
	}
}
