package forward

import (
	"net/netip"
	"testing"

	"groupferry/filters"
	"groupferry/listeners"
)

func planKey(iface string, group, source netip.Addr) filters.PlanKey {
	return filters.PlanKey{Interface: iface, Group: group, Source: source}
}

func TestAffectedKeysScopesToGroup(t *testing.T) {
	store := NewPlanStore()
	g1 := netip.MustParseAddr("239.1.1.1")
	g2 := netip.MustParseAddr("239.1.1.2")
	srcA := netip.MustParseAddr("192.0.2.1")
	srcB := netip.MustParseAddr("192.0.2.2")

	keys := []filters.PlanKey{
		planKey("lab0", g1, srcA),
		planKey("lab0", g1, srcB),
		planKey("lab0", g2, srcA),
		planKey("other", g1, srcA),
	}
	for i, key := range keys {
		plan := filters.Plan{Generation: uint64(i + 1), Key: key, Recipients: []filters.Recipient{}}
		if err := store.Publish(plan); err != nil {
			t.Fatal(err)
		}
	}

	got := store.AffectedKeys(listeners.GroupScope{Interface: "lab0", Group: g1})
	if len(got) != 2 {
		t.Fatalf("affected keys=%d want 2: %#v", len(got), got)
	}
	// Returned sorted by source and scoped strictly to the one group.
	if got[0].Source != srcA || got[1].Source != srcB {
		t.Fatalf("affected keys not scoped/sorted: %#v", got)
	}
	for _, key := range got {
		if key.Group != g1 || key.Interface != "lab0" {
			t.Fatalf("key leaked outside scope: %#v", key)
		}
	}

	// A scope with no published plans returns an empty, non-nil slice.
	if none := store.AffectedKeys(listeners.GroupScope{Interface: "lab0", Group: netip.MustParseAddr("239.9.9.9")}); len(none) != 0 {
		t.Fatalf("unaffected scope returned keys: %#v", none)
	}
}
