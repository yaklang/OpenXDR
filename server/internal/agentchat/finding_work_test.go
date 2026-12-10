package agentchat

import (
	"slices"
	"testing"
)

func TestRestartUnits(t *testing.T) {
	for cmd, want := range map[string][]string{
		"systemctl restart -- nginx.service":             {"nginx"},
		"sudo systemctl --no-block try-restart a b":      {"a", "b"},
		"/usr/bin/systemctl reload-or-restart x.service": {"x"},
		"service nginx restart":                          {"nginx"},
		"df -h; service redis force-reload":              {"redis"},
		"systemctl status nginx":                         nil,
		"systemctl stop nginx":                           nil,
		"service nginx status":                           nil,
		"echo systemctl restart nginx":                   nil,
	} {
		if got := restartUnits(cmd); !slices.Equal(got, want) {
			t.Errorf("%s: got %v want %v", cmd, got, want)
		}
	}
}
