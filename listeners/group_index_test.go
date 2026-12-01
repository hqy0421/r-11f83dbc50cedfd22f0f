package listeners

import (
	"net/netip"
	"testing"
	"time"
)

func scope(iface string, group netip.Addr) GroupScope {
	return GroupScope{Interface: iface, Group: group}
}

func TestGroupIndexTracksBuckets(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	table := NewTable()
	g1 := netip.MustParseAddr("239.1.1.1")
	g2 := netip.MustParseAddr("239.1.1.2")

	k1 := Key{Interface: "lab0", Group: g1, Receiver: "r1"}
	k2 := Key{Interface: "lab0", Group: g1, Receiver: "r2"}
	k3 := Key{Interface: "lab0", Group: g2, Receiver: "r3"}
	for _, key := range []Key{k1, k2, k3} {
		if _, _, err := table.Apply(Upsert{Key: key, Generation: 1, Sequence: 1, ExpiresAt: now.Add(time.Minute), At: now}); err != nil {
			t.Fatal(err)
		}
	}

	if got := table.ActiveGroup(scope("lab0", g1), now); len(got) != 2 {
		t.Fatalf("g1 bucket=%d want 2", len(got))
	}
	if got := table.ActiveGroup(scope("lab0", g2), now); len(got) != 1 {
		t.Fatalf("g2 bucket=%d want 1", len(got))
	}
	if scopes := table.ActiveGroups(); len(scopes) != 2 {
		t.Fatalf("active groups=%d want 2: %#v", len(scopes), scopes)
	}

	// Removing the only member of g2 drops its bucket entirely.
	if _, err := table.Remove(Remove{Key: k3, Generation: 1, Sequence: 1, At: now}); err != nil {
		t.Fatal(err)
	}
	if scopes := table.ActiveGroups(); len(scopes) != 1 || scopes[0].Group != g1 {
		t.Fatalf("empty bucket not reaped: %#v", scopes)
	}
	if got := table.ActiveGroup(scope("lab0", g2), now); len(got) != 0 {
		t.Fatalf("removed group still returns members: %d", len(got))
	}
}

func TestActiveGroupExcludesExpiredMembers(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	table := NewTable()
	group := netip.MustParseAddr("239.2.2.2")
	live := Key{Interface: "lab0", Group: group, Receiver: "live"}
	dead := Key{Interface: "lab0", Group: group, Receiver: "dead"}
	_, _, _ = table.Apply(Upsert{Key: live, Generation: 1, Sequence: 1, ExpiresAt: now.Add(time.Minute), At: now})
	_, _, _ = table.Apply(Upsert{Key: dead, Generation: 1, Sequence: 2, ExpiresAt: now.Add(time.Second), At: now})

	later := now.Add(2 * time.Second)
	got := table.ActiveGroup(scope("lab0", group), later)
	if len(got) != 1 || got[0].Key.Receiver != "live" {
		t.Fatalf("scoped active members=%#v want only live", got)
	}
	// The index still owns the bucket (the expired record is still stored), but a
	// table-level remove reaps it once the bucket is genuinely empty.
	_, _ = table.Remove(Remove{Key: dead, Generation: 1, Sequence: 2, At: later})
	if scopes := table.ActiveGroups(); len(scopes) != 1 {
		t.Fatalf("groups after remove=%d want 1", len(scopes))
	}
}

func TestReplaceRebuildsGroupIndex(t *testing.T) {
	now := time.Unix(100, 0).UTC()
	table := NewTable()
	old := netip.MustParseAddr("239.3.3.3")
	_, _, _ = table.Apply(Upsert{Key: Key{Interface: "lab0", Group: old, Receiver: "stale"}, Generation: 1, Sequence: 1, ExpiresAt: now.Add(time.Minute), At: now})

	freshGroup := netip.MustParseAddr("239.4.4.4")
	members := []Member{
		{Key: Key{Interface: "lab0", Group: freshGroup, Receiver: "a"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
		{Key: Key{Interface: "lab0", Group: freshGroup, Receiver: "b"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
	}
	if err := table.Replace(members, 9, now); err != nil {
		t.Fatal(err)
	}
	// Old index entries must not survive the authoritative replacement.
	if got := table.ActiveGroup(scope("lab0", old), now); len(got) != 0 {
		t.Fatalf("stale index entry survived Replace: %#v", got)
	}
	if got := table.ActiveGroup(scope("lab0", freshGroup), now); len(got) != 2 {
		t.Fatalf("rebuilt bucket=%d want 2", len(got))
	}
	if scopes := table.ActiveGroups(); len(scopes) != 1 || scopes[0].Group != freshGroup {
		t.Fatalf("rebuilt groups=%#v", scopes)
	}
}
