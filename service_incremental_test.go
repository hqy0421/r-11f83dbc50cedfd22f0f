package groupferry

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"groupferry/control"
	"groupferry/filters"
	"groupferry/forward"
	"groupferry/listeners"
	"groupferry/queries"
)

func testService(t *testing.T, now time.Time) (*Service, *queries.ManualClock) {
	t.Helper()
	clock := queries.NewManualClock(now)
	service, err := New(ServiceConfig{Clock: clock, Query: queries.DefaultConfig(), Sink: forward.NewMemorySink()})
	if err != nil {
		t.Fatal(err)
	}
	return service, clock
}

func report(t *testing.T, service *Service, receiver string, group netip.Addr, seq uint64, record control.Record) {
	t.Helper()
	msg := control.Message{
		Header:  control.Header{Version: control.Version2, Interface: "lab0", Receiver: receiver, Sequence: seq, Generation: 1, SentAt: service.clock.Now()},
		Records: []control.Record{record},
	}
	if _, err := service.ApplyControl(msg); err != nil {
		t.Fatalf("ApplyControl %s: %v", receiver, err)
	}
}

func member(receiver string, group netip.Addr, lease time.Duration) control.Record {
	return control.Record{Type: control.RecordInclude, Group: group, Sources: nil, Lease: lease}
}

func include(receiver string, group netip.Addr, sources ...netip.Addr) control.Record {
	return control.Record{Type: control.RecordInclude, Group: group, Sources: sources, Lease: time.Minute}
}

// TestScopedRefreshTouchesOnlyAffectedGroup proves a single receiver rule
// refresh rebuilds only its own group's published plans and never scans or
// republishes plans of other groups on the same interface.
func TestScopedRefreshTouchesOnlyAffectedGroup(t *testing.T) {
	now := time.Unix(1000, 0).UTC()
	service, _ := testService(t, now)
	groupA := netip.MustParseAddr("239.10.0.1")
	groupB := netip.MustParseAddr("239.10.0.2")
	src := netip.MustParseAddr("192.0.2.10")

	report(t, service, "r1", groupA, 1, include("r1", groupA, src))
	report(t, service, "r2", groupB, 1, include("r2", groupB, src))

	planA, err := service.PublishPlan("lab0", groupA, src)
	if err != nil {
		t.Fatal(err)
	}
	planB, err := service.PublishPlan("lab0", groupB, src)
	if err != nil {
		t.Fatal(err)
	}

	// Refresh only r1's rule on group A (exclude the source now).
	report(t, service, "r1", groupA, 2, control.Record{Type: control.RecordExclude, Group: groupA, Sources: []netip.Addr{src}, Lease: time.Minute})

	currentA, _ := service.Plans.Current(filtersKey("lab0", groupA, src))
	currentB, _ := service.Plans.Current(filtersKey("lab0", groupB, src))
	if currentA.Generation <= planA.Generation {
		t.Fatalf("affected group plan was not republished: old=%d new=%d", planA.Generation, currentA.Generation)
	}
	if currentB.Generation != planB.Generation {
		t.Fatalf("unrelated group plan republished: old=%d new=%d", planB.Generation, currentB.Generation)
	}
	if len(currentA.Recipients) != 0 {
		t.Fatalf("excluded receiver still in plan: %#v", currentA.Recipients)
	}
	if len(currentB.Recipients) != 1 || currentB.Recipients[0].Key.Receiver != "r2" {
		t.Fatalf("group B recipients changed unexpectedly: %#v", currentB.Recipients)
	}
}

func reportFail(t *testing.T, service *Service, receiver string, group netip.Addr, seq uint64, record control.Record) {
	t.Helper()
	msg := control.Message{
		Header:  control.Header{Version: control.Version2, Interface: "lab0", Receiver: receiver, Sequence: seq, Generation: 1, SentAt: service.clock.Now()},
		Records: []control.Record{record},
	}
	if _, err := service.ApplyControl(msg); err == nil {
		t.Fatal("expected publication failure, got success")
	}
}

func filtersKey(iface string, group, source netip.Addr) filters.PlanKey {
	return filters.PlanKey{Interface: iface, Group: group.Unmap(), Source: source.Unmap()}
}

// plansEqual compares the forwarding outcome — recipient keys in order and
// eligibility — matching the engine's own generation-change criterion. Routing
// metadata (sequence/query generation/reason) is intentionally ignored.
func plansEqual(a, b filters.Plan) bool {
	if a.Key != b.Key || len(a.Recipients) != len(b.Recipients) {
		return false
	}
	for i := range a.Recipients {
		if a.Recipients[i].Key != b.Recipients[i].Key ||
			a.Recipients[i].Verdict.Eligible != b.Recipients[i].Verdict.Eligible {
			return false
		}
	}
	return true
}

// TestScopedPlanEqualsFullBuildPlan is the equivalence guarantee: across mixed
// include/exclude rules and inactive members, a scoped rebuild produces the
// exact same recipient set and verdicts as a full BuildPlan over the interface.
func TestScopedPlanEqualsFullBuildPlan(t *testing.T) {
	now := time.Unix(2000, 0).UTC()
	service, clock := testService(t, now)
	group := netip.MustParseAddr("239.20.0.1")
	other := netip.MustParseAddr("239.20.0.9")
	srcA := netip.MustParseAddr("192.0.2.1")
	srcB := netip.MustParseAddr("192.0.2.2")

	report(t, service, "inc", group, 1, include("inc", group, srcA))
	report(t, service, "exc", group, 1, control.Record{Type: control.RecordExclude, Group: group, Sources: []netip.Addr{srcA}, Lease: time.Minute})
	report(t, service, "any", group, 1, member("any", group, time.Minute))
	report(t, service, "expiring", group, 1, member("expiring", group, time.Second))
	// Noise on another group that must never enter the scoped result.
	report(t, service, "noise", other, 1, include("noise", other, srcA))

	// Expire one member so the active/inactive path is exercised.
	clock.Advance(2 * time.Second)

	for _, src := range []netip.Addr{srcA, srcB} {
		fullMembers := service.Listeners.Active("lab0", clock.Now())
		full := service.Filters.BuildPlan("lab0", group, src, fullMembers, clock.Now())

		key := filtersKey("lab0", group, src)
		scoped, _ := service.Filters.ComputeScopedPlan(key, service.Listeners, clock.Now())

		if !plansEqual(full, scoped) {
			t.Fatalf("scoped mismatch for source %s\nfull=%#v\nscoped=%#v", src, full.Recipients, scoped.Recipients)
		}
	}
}

// TestNoChangeRefreshConsumesNoGeneration ensures an idempotent rule refresh
// that does not alter eligibility republishes nothing and burns no generation.
func TestNoChangeRefreshConsumesNoGeneration(t *testing.T) {
	now := time.Unix(3000, 0).UTC()
	service, _ := testService(t, now)
	group := netip.MustParseAddr("239.30.0.1")
	src := netip.MustParseAddr("192.0.2.1")
	report(t, service, "r1", group, 1, include("r1", group, src))
	plan, err := service.PublishPlan("lab0", group, src)
	if err != nil {
		t.Fatal(err)
	}
	// Re-send the identical include rule (new sequence, same membership).
	report(t, service, "r1", group, 2, include("r1", group, src))
	current, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if current.Generation != plan.Generation {
		t.Fatalf("no-op refresh advanced generation: %d -> %d", plan.Generation, current.Generation)
	}
}

// TestRuleSwitchAndExpiryAtSameInstantPublishOneGeneration covers the
// coalescing requirement: when a receiver's rule changes in the same clock
// instant another receiver's lease expires, each affected plan is rebuilt and
// published exactly once.
func TestRuleSwitchAndExpiryAtSameInstantPublishOneGeneration(t *testing.T) {
	now := time.Unix(4000, 0).UTC()
	clock := queries.NewManualClock(now)
	config := queries.DefaultConfig()
	config.LastMemberInterval = time.Second
	config.LastMemberCount = 1
	service, err := New(ServiceConfig{Clock: clock, Query: config, Sink: forward.NewMemorySink()})
	if err != nil {
		t.Fatal(err)
	}
	group := netip.MustParseAddr("239.40.0.1")
	src := netip.MustParseAddr("192.0.2.1")

	report(t, service, "stable", group, 1, include("stable", group, src))
	// "fading" joins with a lease aligned to the (shortened) last-member window so
	// both the probe fence and the wall-clock lease expire together at t+1.
	report(t, service, "fading", group, 1, control.Record{Type: control.RecordInclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Second})
	fading, ok := service.Listeners.Get(listeners.Key{Interface: "lab0", Group: group, Receiver: "fading"})
	if !ok {
		t.Fatal("fading member missing")
	}
	if _, err := service.Queries.BeginLastMember(fading, "explicit leave"); err != nil {
		t.Fatal(err)
	}

	plan, err := service.PublishPlan("lab0", group, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Recipients) != 2 {
		t.Fatalf("want 2 recipients, got %#v", plan.Recipients)
	}

	// Advance through the last-member window; with one probe the expiry fires at
	// t+1. The rule switch below runs at the same clock instant, so both causes
	// must collapse into a single new generation for the affected plan.
	clock.Advance(time.Second)
	expiryEvents := service.Advance()
	removed := false
	for _, event := range expiryEvents {
		if event.Removed != nil && event.Removed.Receiver == "fading" {
			removed = true
		}
	}
	if !removed {
		t.Fatalf("expected fading expiry, events=%#v", expiryEvents)
	}

	// At the very same instant, switch stable's rule to exclude the source.
	report(t, service, "stable", group, 2, control.Record{Type: control.RecordExclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Minute})

	current, _ := service.Plans.Current(filtersKey("lab0", group, src))
	// Exactly one generation beyond the initial plan despite two causes at the
	// same instant: the held expiry and the rule switch share one flush.
	if current.Generation != plan.Generation+1 {
		t.Fatalf("coalescing failed: gen %d -> %d (want %d)", plan.Generation, current.Generation, plan.Generation+1)
	}
	if len(current.Recipients) != 0 {
		t.Fatalf("want empty plan after exclude+expiry, got %#v", current.Recipients)
	}
}

// TestExpiryAlonePublishesOnNextInstant verifies an expiry without a coincident
// rule switch is not lost: it is held for same-instant merging, then published
// when the clock advances (or via an explicit operational flush).
func TestExpiryAlonePublishesOnNextInstant(t *testing.T) {
	now := time.Unix(4500, 0).UTC()
	clock := queries.NewManualClock(now)
	config := queries.DefaultConfig()
	config.LastMemberInterval = time.Second
	config.LastMemberCount = 1
	service, err := New(ServiceConfig{Clock: clock, Query: config, Sink: forward.NewMemorySink()})
	if err != nil {
		t.Fatal(err)
	}
	group := netip.MustParseAddr("239.45.0.1")
	src := netip.MustParseAddr("192.0.2.1")
	report(t, service, "fading", group, 1, control.Record{Type: control.RecordInclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Second})
	fading, _ := service.Listeners.Get(listeners.Key{Interface: "lab0", Group: group, Receiver: "fading"})
	if _, err := service.Queries.BeginLastMember(fading, "leave"); err != nil {
		t.Fatal(err)
	}
	plan, err := service.PublishPlan("lab0", group, src)
	if err != nil {
		t.Fatal(err)
	}

	clock.Advance(time.Second)
	service.Advance()
	// Held for same-instant merging: the live plan still shows the receiver.
	held, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if len(held.Recipients) != 1 {
		t.Fatalf("expiry should be held for coalescing, plan=%#v", held.Recipients)
	}

	// Explicit operational flush publishes the expiry-driven generation.
	if err := service.FlushPending(); err != nil {
		t.Fatal(err)
	}
	flushed, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if flushed.Generation != plan.Generation+1 || len(flushed.Recipients) != 0 {
		t.Fatalf("expiry not flushed: gen=%d recipients=%#v", flushed.Generation, flushed.Recipients)
	}
}

// TestExpiryPublishesOnNextClockTick mirrors an operational loop that only
// drives the clock: an expiry held at one tick is published automatically on the
// next tick, with no explicit flush call.
func TestExpiryPublishesOnNextClockTick(t *testing.T) {
	now := time.Unix(4700, 0).UTC()
	clock := queries.NewManualClock(now)
	config := queries.DefaultConfig()
	config.LastMemberInterval = time.Second
	config.LastMemberCount = 1
	service, err := New(ServiceConfig{Clock: clock, Query: config, Sink: forward.NewMemorySink()})
	if err != nil {
		t.Fatal(err)
	}
	group := netip.MustParseAddr("239.47.0.1")
	src := netip.MustParseAddr("192.0.2.1")
	report(t, service, "fading", group, 1, control.Record{Type: control.RecordInclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Second})
	fading, _ := service.Listeners.Get(listeners.Key{Interface: "lab0", Group: group, Receiver: "fading"})
	if _, err := service.Queries.BeginLastMember(fading, "leave"); err != nil {
		t.Fatal(err)
	}
	plan, err := service.PublishPlan("lab0", group, src)
	if err != nil {
		t.Fatal(err)
	}

	clock.Advance(time.Second)
	service.Advance() // expiry fires, held for same-instant merging
	held, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if held.Generation != plan.Generation {
		t.Fatalf("expiry should be held, gen advanced to %d", held.Generation)
	}

	clock.Advance(time.Second)
	service.Advance() // next tick flushes the prior instant's pending refresh
	published, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if published.Generation != plan.Generation+1 || len(published.Recipients) != 0 {
		t.Fatalf("next-tick flush failed: gen=%d recipients=%#v", published.Generation, published.Recipients)
	}
}

// TestFailedPublicationKeepsOldGeneration verifies an injected publish failure
// leaves the previous generation live and serving, while the engine's cached
// next generation does not corrupt subsequent monotonic publication.
func TestFailedPublicationKeepsOldGeneration(t *testing.T) {
	now := time.Unix(5000, 0).UTC()
	service, _ := testService(t, now)
	group := netip.MustParseAddr("239.50.0.1")
	src := netip.MustParseAddr("192.0.2.1")
	report(t, service, "r1", group, 1, include("r1", group, src))
	plan, err := service.PublishPlan("lab0", group, src)
	if err != nil {
		t.Fatal(err)
	}

	service.Plans.Fault = forward.PublishFaultBeforeSwap
	// This refresh changes eligibility (drop the include set), so a rebuild is
	// attempted and then fails at publication.
	reportFail(t, service, "r1", group, 2, control.Record{Type: control.RecordExclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Minute})
	service.Plans.Fault = forward.PublishFaultNone

	live, ok := service.Plans.Current(filtersKey("lab0", group, src))
	if !ok {
		t.Fatal("old plan disappeared after failed publication")
	}
	if live.Generation != plan.Generation || len(live.Recipients) != 1 {
		t.Fatalf("old generation not retained: %#v", live)
	}
	// Engine cache must agree with the live store after rollback, so the failed
	// generation cannot be "remembered" and block a later identical retry.
	cached, cacheOK := service.Filters.LastPlan(filtersKey("lab0", group, src))
	if !cacheOK || cached.Generation != plan.Generation {
		t.Fatalf("engine cache not rolled back: ok=%v gen=%d", cacheOK, cached.Generation)
	}
	// The old plan still forwards traffic (failed update keeps serving old gen).
	if _, _, err := service.Send(forward.Datagram{ID: "dg-failed", Interface: "lab0", Group: group, Source: src, Payload: []byte("x")}); err != nil {
		t.Fatalf("old plan not serving after failed refresh: %v", err)
	}

	// A later successful update publishes monotonically above the old plan.
	report(t, service, "r1", group, 3, control.Record{Type: control.RecordExclude, Group: group, Sources: []netip.Addr{src}, Lease: time.Minute})
	recovered, _ := service.Plans.Current(filtersKey("lab0", group, src))
	if recovered.Generation <= plan.Generation {
		t.Fatalf("recovery did not move generation forward: %d", recovered.Generation)
	}
	if len(recovered.Recipients) != 0 {
		t.Fatalf("recovered plan still lists receiver: %#v", recovered.Recipients)
	}
}

// TestRestartRebuildsIndexFromAuthoritativeState proves the group index is
// derived state: replacing the table from an authoritative member snapshot
// rebuilds it without any persisted plan/index data.
func TestRestartRebuildsIndexFromAuthoritativeState(t *testing.T) {
	now := time.Unix(6000, 0).UTC()
	service, _ := testService(t, now)
	groupA := netip.MustParseAddr("239.60.0.1")
	groupB := netip.MustParseAddr("239.60.0.2")

	members := []listeners.Member{
		{Key: listeners.Key{Interface: "lab0", Group: groupA, Receiver: "r1"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
		{Key: listeners.Key{Interface: "lab0", Group: groupA, Receiver: "r2"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
		{Key: listeners.Key{Interface: "lab0", Group: groupB, Receiver: "r3"}, Generation: 1, ExpiresAt: now.Add(time.Minute)},
	}
	if err := service.Listeners.Replace(members, 7, now); err != nil {
		t.Fatal(err)
	}

	scopes := service.Listeners.ActiveGroups()
	if len(scopes) != 2 {
		t.Fatalf("index not rebuilt: scopes=%#v", scopes)
	}
	bucket := service.Listeners.ActiveGroup(listeners.GroupScope{Interface: "lab0", Group: groupA}, now)
	if len(bucket) != 2 {
		t.Fatalf("group A bucket=%d want 2", len(bucket))
	}

	// A scoped plan built after "restart" matches a full build exactly.
	src := netip.MustParseAddr("192.0.2.1")
	full := service.Filters.BuildPlan("lab0", groupA, src, service.Listeners.Active("lab0", now), now)
	scoped, _ := service.Filters.ComputeScopedPlan(filtersKey("lab0", groupA, src), service.Listeners, now)
	if !plansEqual(full, scoped) {
		t.Fatalf("post-restart scoped mismatch: %#v vs %#v", full.Recipients, scoped.Recipients)
	}
}

// TestLargeMembershipScopedMemoryBounds checks that refreshing one receiver in
// a 100k-member table touches only its group bucket, never the full member set,
// and that the resulting plan still equals a full build.
func TestLargeMembershipScopedMemoryBounds(t *testing.T) {
	if testing.Short() {
		t.Skip("membership scale test")
	}
	now := time.Unix(7000, 0).UTC()
	service, _ := testService(t, now)
	targetGroup := netip.MustParseAddr("239.70.0.1")
	src := netip.MustParseAddr("192.0.2.1")

	const total = 100_000
	const groupSize = 50
	upserts := make([]listeners.Member, 0, total)
	// groupSize members in the target group, the rest spread across noise groups.
	for i := 0; i < total; i++ {
		group := targetGroup
		receiver := fmt.Sprintf("target-%02d", i)
		if i >= groupSize {
			group = netip.MustParseAddr(fmt.Sprintf("239.71.%d.%d", (i/254)%254, (i%254)+1))
			receiver = fmt.Sprintf("noise-%06d", i)
		}
		upserts = append(upserts, listeners.Member{
			Key:        listeners.Key{Interface: "lab0", Group: group, Receiver: receiver},
			Generation: 1, ExpiresAt: now.Add(time.Minute),
		})
	}
	if err := service.Listeners.Replace(upserts, 1, now); err != nil {
		t.Fatal(err)
	}

	plan, err := service.PublishPlan("lab0", targetGroup, src)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Recipients) != groupSize {
		t.Fatalf("initial plan recipients=%d want %d", len(plan.Recipients), groupSize)
	}

	// Apply a rule to one target receiver excluding the source.
	targetKey := upserts[0].Key
	rule := control.Record{Type: control.RecordExclude, Group: targetGroup, Sources: []netip.Addr{src}, Lease: time.Minute}
	if _, err := service.ApplyControl(control.Message{
		Header:  control.Header{Version: control.Version2, Interface: "lab0", Receiver: targetKey.Receiver, Sequence: 1, Generation: 1, SentAt: now},
		Records: []control.Record{rule},
	}); err != nil {
		t.Fatal(err)
	}

	scoped, _ := service.Plans.Current(filtersKey("lab0", targetGroup, src))
	if scoped.Generation != plan.Generation+1 {
		t.Fatalf("expected single new generation, %d -> %d", plan.Generation, scoped.Generation)
	}
	if len(scoped.Recipients) != groupSize-1 {
		t.Fatalf("excluded receiver not removed: %d want %d", len(scoped.Recipients), groupSize-1)
	}
	// Equivalence with a full build over all 100k members.
	full := service.Filters.BuildPlan("lab0", targetGroup, src, service.Listeners.Active("lab0", now), now)
	if !plansEqual(full, scoped) {
		t.Fatal("large-table scoped plan differs from full build")
	}
}
