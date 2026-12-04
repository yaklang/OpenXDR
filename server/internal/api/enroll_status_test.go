package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"openxdr/server/internal/enroll"
)

func TestEnrollmentAvailability(t *testing.T) {
	for _, tc := range []struct {
		name, grpc    string
		packages      []string
		agent, sensor bool
	}{
		{"no_packages", "https://srv:8081", nil, false, false},
		{"agent_only", "https://srv:8081", []string{"agent"}, true, false},
		{"sensor_only", "https://srv:8081", []string{"sensor"}, false, true},
		{"packages_ready", "https://srv:8081", []string{"agent", "sensor"}, true, true},
		{"missing_server_address", "", []string{"agent", "sensor"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, kind := range tc.packages {
				if err := os.WriteFile(filepath.Join(dir, "openxdr-"+kind+"-linux-arm64"), []byte("fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			h := EnrollTokens(nil, &enroll.Service{GRPCURL: tc.grpc}, enroll.NewDists(dir))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/api/enroll-tokens/status", nil))
			var status struct {
				Enabled, SensorEnabled     bool
				Reason, SensorReason       string
				Platforms, SensorPlatforms []string
			}
			if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			if w.Code != 200 || status.Enabled != tc.agent || status.SensorEnabled != tc.sensor || (status.Reason == "") != tc.agent || (status.SensorReason == "") != tc.sensor {
				t.Fatalf("状态与可用安装包不符: %s", w.Body.String())
			}
			for _, kind := range tc.packages {
				platforms := status.Platforms
				if kind == "sensor" {
					platforms = status.SensorPlatforms
				}
				if len(platforms) != 1 || platforms[0] != "linux-arm64" {
					t.Fatalf("%s 平台清单不符: %v", kind, platforms)
				}
			}
		})
	}
}
