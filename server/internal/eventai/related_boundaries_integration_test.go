//go:build integration

package eventai

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"openxdr/server/ent"
	"openxdr/server/ent/event"
	"openxdr/server/ent/predicate"
	"openxdr/server/internal/testdb"
)

func TestRelatedCandidateBoundaries(t *testing.T) {
	ctx, db := testdb.New(t)
	now := time.Now().UTC().Truncate(time.Second)
	row := func(offset time.Duration) *ent.EventCreate {
		return db.Event.Create().SetTs(now.Add(offset)).SetSource("agent").SetClassUID(1007).SetRaw(json.RawMessage(`{}`))
	}
	host := func(name string) uuid.UUID { return db.Asset.Create().SetHostname(name).SaveX(ctx).ID }
	check := func(t *testing.T, target *ent.Event, scope []predicate.Event, relation string, want ...uuid.UUID) {
		t.Helper()
		groups, err := Related(ctx, db, scope, target)
		if err != nil {
			t.Fatal(err)
		}
		var ids []uuid.UUID
		for _, group := range groups {
			if group.Relation != relation {
				t.Fatalf("意外关联类型 %s，期望 %s", group.Relation, relation)
			}
			for _, e := range group.Events {
				ids = append(ids, e.ID)
			}
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("%s 候选 %v，期望 %v", relation, ids, want)
		}
	}
	t.Run("earliest_parent_record_represents_ancestor", func(t *testing.T) {
		p := uuid.New()
		row(-time.Minute).SetProcessGUID(p).SaveX(ctx)
		first := row(-time.Hour).SetProcessGUID(p).SaveX(ctx)
		target := row(0).SetParentProcessGUID(p).SaveX(ctx)
		check(t, target, nil, "ancestor", first.ID)
	})
	t.Run("caps_ancestor_chain_at_four", func(t *testing.T) {
		ids := make([]uuid.UUID, 6)
		for i := range ids {
			ids[i] = uuid.New()
		}
		var want []uuid.UUID
		for i := range 5 {
			e := row(-time.Duration(i+1) * time.Hour).SetProcessGUID(ids[i]).SetParentProcessGUID(ids[i+1]).SaveX(ctx)
			want = append(want, e.ID)
		}
		check(t, row(0).SetParentProcessGUID(ids[0]).SaveX(ctx), nil, "ancestor", want[:4]...)
	})
	t.Run("cycle_emits_each_ancestor_once", func(t *testing.T) {
		a, b := uuid.New(), uuid.New()
		first := row(-time.Hour).SetProcessGUID(a).SetParentProcessGUID(b).SaveX(ctx)
		second := row(-time.Hour).SetProcessGUID(b).SetParentProcessGUID(a).SaveX(ctx)
		check(t, row(0).SetParentProcessGUID(a).SaveX(ctx), nil, "ancestor", first.ID, second.ID)
	})
	t.Run("out_of_scope_parent_hides_chain", func(t *testing.T) {
		p, grand := uuid.New(), uuid.New()
		row(-time.Hour).SetProcessGUID(p).SetParentProcessGUID(grand).SetSource("hidden").SaveX(ctx)
		row(-2 * time.Hour).SetProcessGUID(grand).SaveX(ctx)
		check(t, row(0).SetParentProcessGUID(p).SaveX(ctx), []predicate.Event{event.SourceEQ("agent")}, "ancestor")
	})
	t.Run("process_precedes_nearby_and_excludes_target", func(t *testing.T) {
		a, p := host("proc"), uuid.New()
		target := row(0).SetAssetID(a).SetProcessGUID(p).SaveX(ctx)
		match := row(time.Second).SetAssetID(a).SetProcessGUID(p).SaveX(ctx)
		check(t, target, nil, "process", match.ID)
	})
	t.Run("children_follow_event_time", func(t *testing.T) {
		p := uuid.New()
		later := row(time.Minute).SetParentProcessGUID(p).SaveX(ctx)
		first := row(time.Second).SetParentProcessGUID(p).SaveX(ctx)
		check(t, row(0).SetProcessGUID(p).SaveX(ctx), nil, "child", first.ID, later.ID)
	})
	t.Run("beside_target_includes_both_time_boundaries", func(t *testing.T) {
		a := host("nearby")
		first := row(-2 * time.Minute).SetAssetID(a).SaveX(ctx)
		last := row(2 * time.Minute).SetAssetID(a).SaveX(ctx)
		row(2*time.Minute + time.Microsecond).SetAssetID(a).SaveX(ctx)
		row(-2*time.Minute - time.Microsecond).SetAssetID(a).SaveX(ctx)
		check(t, row(0).SetAssetID(a).SaveX(ctx), nil, "nearby", first.ID, last.ID)
	})
	t.Run("identical_connection_precedes_peer", func(t *testing.T) {
		tuple := "tcp:192.0.2.3:5000>198.51.100.20:443"
		match := row(time.Hour).SetConnTuple(tuple).SaveX(ctx)
		check(t, row(0).SetAssetID(host("conn")).SetConnTuple(tuple).SaveX(ctx), nil, "connection", match.ID)
	})
	t.Run("peer_window_matches_either_connection_direction", func(t *testing.T) {
		dst := "tcp:192.0.2.2:10>198.51.100.21:20"
		src := "tcp:198.51.100.21:20>192.0.2.3:30"
		first := row(-24 * time.Hour).SetConnTuple(dst).SaveX(ctx)
		last := row(24 * time.Hour).SetConnTuple(src).SaveX(ctx)
		row(24*time.Hour + time.Microsecond).SetConnTuple(src).SaveX(ctx)
		check(t, row(0).SetAssetID(host("peer")).SetConnTuple("tcp:192.0.2.4:40>198.51.100.21:20").SaveX(ctx), nil, "peer", last.ID, first.ID)
	})
	t.Run("peer_requires_different_asset_or_unknown_owner", func(t *testing.T) {
		a := host("owner")
		tuple := "tcp:192.0.2.5:5000>198.51.100.22:80"
		row(time.Hour).SetAssetID(a).SetConnTuple(tuple).SaveX(ctx)
		other := row(time.Hour).SetConnTuple(tuple).SaveX(ctx)
		check(t, row(0).SetAssetID(a).SetConnTuple("tcp:192.0.2.6:7000>198.51.100.22:80").SaveX(ctx), nil, "peer", other.ID)
	})
}
