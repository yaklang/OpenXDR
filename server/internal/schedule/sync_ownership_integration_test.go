//go:build integration

package schedule

import (
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"openxdr/server/ent"
	"openxdr/server/internal/testdb"
)

func syncPreset(t *testing.T, db *ent.Client, yaml string) *ent.Task {
	t.Helper()
	spec, err := parseSpec([]byte("id: audit\nprompt: 检查\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	if err := Sync(t.Context(), db, []Spec{spec}); err != nil {
		t.Fatal(err)
	}
	return db.Task.GetX(t.Context(), spec.ID)
}

func TestPresetSyncOwnership(t *testing.T) {
	const daily = "schedule: '@daily'\n"
	const hourly = "schedule: '@hourly'\n"
	t.Run("removed_yaml_options_revert_to_defaults", func(t *testing.T) {
		_, db := testdb.New(t)
		task := syncPreset(t, db, daily+"model: night-model\ntargets:\n  group: east\napproval_timeout: 3m\n")
		if task.Model != "night-model" || task.TargetGroup != "east" || task.ApprovalTimeoutSeconds != 180 {
			t.Fatal(task)
		}
		task = syncPreset(t, db, hourly)
		if task.Model != "" || task.TargetGroup != "*" || task.ApprovalTimeoutSeconds != 600 || task.Schedule != "@hourly" {
			t.Fatal(task)
		}
	})
	t.Run("custom_schedule_survives_preset_schedule_change", func(t *testing.T) {
		ctx, db := testdb.New(t)
		task := syncPreset(t, db, daily)
		db.Task.UpdateOneID(task.ID).SetCustomSchedule("15 9 * * *").ExecX(ctx)
		task = syncPreset(t, db, hourly)
		if task.CustomSchedule == nil || *task.CustomSchedule != "15 9 * * *" || task.Schedule != "@hourly" {
			t.Fatal(task)
		}
	})
	t.Run("group_overrides_survive_default_changes", func(t *testing.T) {
		ctx, db := testdb.New(t)
		task := syncPreset(t, db, daily+"enabled: false\n")
		overrides := map[string]bool{uuid.NewString(): true, uuid.NewString(): false}
		db.Task.UpdateOneID(task.ID).SetGroupEnabled(overrides).ExecX(ctx)
		task = syncPreset(t, db, hourly+"enabled: true\n")
		if task.Enabled || !maps.Equal(task.GroupEnabled, overrides) {
			t.Fatal(task)
		}
	})
	t.Run("sync_preserves_pending_manual_request", func(t *testing.T) {
		ctx, db := testdb.New(t)
		task := syncPreset(t, db, daily)
		request := time.Now().UTC().Truncate(time.Microsecond)
		db.Task.UpdateOneID(task.ID).SetRunRequestedAt(request).ExecX(ctx)
		task = syncPreset(t, db, hourly)
		if task.RunRequestedAt == nil || !task.RunRequestedAt.Equal(request) {
			t.Fatal(task.RunRequestedAt)
		}
	})
	t.Run("restored_preset_retains_identity_and_run_history", func(t *testing.T) {
		ctx, db := testdb.New(t)
		task := syncPreset(t, db, daily)
		run := db.TaskRun.Create().SetGroupID(uuid.New()).SetTaskID(task.ID).SetStatus("succeeded").SaveX(ctx)
		if err := Sync(ctx, db, nil); err != nil {
			t.Fatal(err)
		}
		if !db.Task.GetX(ctx, task.ID).Removed {
			t.Fatal("移除预设后仍在调度")
		}
		active := syncPreset(t, db, hourly)
		history := db.TaskRun.GetX(ctx, run.ID)
		if active.Removed || !active.CreatedAt.Equal(task.CreatedAt) || history.TaskID != active.ID || history.Status != "succeeded" {
			t.Fatal(active, history)
		}
	})
}
