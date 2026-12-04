package main

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestArchiveArguments(t *testing.T) {
	id := uuid.NewString()
	const day = "2026-03-01"
	for _, tc := range []struct {
		name, cmd string
		args      []string
		want      string
	}{
		{"missing_from", "shadow", []string{"-to", day}, "-from"},
		{"invalid_end_date", "shadow", []string{"-from", day, "-to", "2026-02-30"}, "-to"},
		{"invalid_class_in_list", "shadow", []string{"-from", day, "-to", day, "-classes", "4003, typo"}, "-classes"},
		{"shadow_needs_confirmation", "shadow", []string{"-from", day, "-to", day}, "-confirm"},
		{"verify_needs_run", "verify", nil, "-run"},
		{"invalid_status_run", "status", []string{"-run", "invalid"}, "-run"},
		{"invalid_report_run", "report", []string{"-run", day}, "-run"},
		{"invalid_event_id", "locate", []string{"-id", "invalid"}, "-id"},
		{"missing_materialize_id", "materialize", nil, "-id"},
		{"materialize_needs_confirmation", "materialize", []string{"-id", id}, "-confirm"},
		{"plan_requires_day", "plan", []string{"-run", id}, "-day"},
		{"swap_needs_confirmation", "swap", []string{"-run", id, "-day", day}, "-confirm"},
		{"restore_needs_confirmation", "restore", []string{"-run", id, "-day", day}, "-confirm"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := run(t.Context(), nil, tc.cmd, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("期望提示 %s，得到 %v", tc.want, err)
			}
		})
	}
}
