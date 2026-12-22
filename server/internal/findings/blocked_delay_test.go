package findings

import (
	"testing"
	"time"
)

func TestBlockedDelayGrowsDespiteEvidenceUpdates(t *testing.T) {
	for _, blocker := range []string{"permission", "external_dependency"} {
		t.Run(blocker, func(t *testing.T) {
			w := Work{Blocker: blocker}
			for round, hours := range []int{6, 12, 24, 48, 72, 72} {
				evidenceAt := time.Now().Add(time.Duration(round) * time.Hour)
				w.EvidenceAt = &evidenceAt
				want := time.Duration(hours) * time.Hour
				if blocker == "external_dependency" {
					want = min(want, 12*time.Hour)
				}
				before := w.BlockedRounds
				if got := BlockedDelay(&w, false); got != want {
					t.Fatal(got, want)
				}
				if w.BlockedRounds != before {
					t.Fatal("保存计划不应累计轮次")
				}
				if got := BlockedDelay(&w, true); got != want {
					t.Fatal(got, want)
				}
			}
		})
	}
}
func TestBlockedDelayResets(t *testing.T) {
	for _, change := range []string{"clear", "change"} {
		t.Run(change, func(t *testing.T) {
			w := Work{Blocker: "permission"}
			for range 4 {
				BlockedDelay(&w, true)
			}
			switch change {
			case "clear":
				w.Blocker = ""
			case "change":
				w.Blocker = "unsupported"
			}
			want := 6 * time.Hour
			if change == "clear" {
				want = 0
			}
			if got := BlockedDelay(&w, false); got != want || w.BlockedRounds != 0 {
				t.Fatal(got, w.BlockedRounds)
			}
		})
	}
}

func TestEarlierWakeIgnoresModelWakeAtForWaitingBlockers(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	soon := now.Add(30 * time.Minute)
	retry := now.Add(2 * time.Hour)
	base := now.Add(24 * time.Hour)

	for _, blocker := range []string{
		"manual_business_decision",
		"legacy_decommission_confirm",
		"permission",
		"unsupported",
		"external_dependency",
	} {
		w := Work{Blocker: blocker, WakeAt: &soon}
		if got := EarlierWake(&w, now, base); !got.Equal(base) {
			t.Fatalf("%s 不应被模型 wake_at 提前: got=%v want=%v", blocker, got, base)
		}
		w.RetryAt = &retry
		if got := EarlierWake(&w, now, base); !got.Equal(retry) {
			t.Fatalf("%s 服务端 RetryAt 仍应生效: got=%v want=%v", blocker, got, retry)
		}
	}

	for _, blocker := range []string{"", "maintenance_window_required", "cooldown", "policy_required"} {
		w := Work{Blocker: blocker, WakeAt: &soon}
		if got := EarlierWake(&w, now, base); !got.Equal(soon) {
			t.Fatalf("%q 应保留模型 wake_at 提前能力: got=%v want=%v", blocker, got, soon)
		}
	}
}
