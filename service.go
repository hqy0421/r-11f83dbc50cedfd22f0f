package groupferry

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"groupferry/control"
	"groupferry/filters"
	"groupferry/forward"
	"groupferry/listeners"
	"groupferry/monitor"
	"groupferry/queries"
)

type Service struct {
	mu           sync.Mutex
	clock        queries.Clock
	Listeners    *listeners.Table
	Filters      *filters.Engine
	Queries      *queries.Scheduler
	Plans        *forward.PlanStore
	Forward      *forward.Engine
	Monitor      *monitor.Reconciler
	Ledger       *monitor.Ledger
	defaultLease time.Duration
	replay       *control.ReplayGuard
	// dirty scopes a refresh to the (interface, group) buckets a transaction
	// actually touched. flushRefreshes expands each bucket only to its already
	// published sources and rebuilds just those plans, never the interface.
	dirty map[listeners.GroupScope]struct{}
	// pendingSince records the clock instant of held expiry-driven refreshes, so
	// a same-instant rule switch can merge into one flush before publication.
	pendingSince time.Time
}

type ServiceConfig struct {
	Clock queries.Clock
	Query queries.Config
	Sink  forward.Sink
}

func New(config ServiceConfig) (*Service, error) {
	if config.Clock == nil {
		config.Clock = queries.RealClock{}
	}
	if config.Sink == nil {
		config.Sink = forward.NewMemorySink()
	}
	if config.Query.DefaultLease == 0 {
		config.Query = queries.DefaultConfig()
	}
	table := listeners.NewTable()
	scheduler, err := queries.NewScheduler(config.Clock, table, config.Query)
	if err != nil {
		return nil, err
	}
	plans := forward.NewPlanStore()
	engine, err := forward.NewEngine(plans, config.Sink, config.Clock.Now)
	if err != nil {
		return nil, err
	}
	replay, err := control.NewReplayGuard(64)
	if err != nil {
		return nil, err
	}
	service := &Service{clock: config.Clock, Listeners: table, Filters: filters.NewEngine(), Queries: scheduler, Plans: plans, Forward: engine, Monitor: monitor.New(config.Clock.Now), Ledger: monitor.NewLedger(4096), defaultLease: config.Query.DefaultLease, replay: replay, dirty: make(map[listeners.GroupScope]struct{})}
	return service, nil
}

// ApplyControl applies all records under a service transaction lock. Decode and
// validation happen before this call, and a staged copy of affected state is
// validated before live state changes, preventing partial multi-record frames.
func (s *Service) ApplyControl(message control.Message) (control.Receipt, error) {
	message = control.Normalize(message)
	if err := control.Validate(message); err != nil {
		return control.Receipt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	receipt := control.Receipt{Sequence: message.Header.Sequence, Generation: message.Header.Generation}
	switch s.replay.Decide(message.Header) {
	case control.ReplayDuplicate:
		receipt.Duplicate = true
		return receipt, nil
	case control.ReplayTooOld:
		return control.Receipt{}, control.ErrReplayTooOld
	case control.ReplayStaleGeneration:
		return control.Receipt{}, control.ErrReplayStaleGeneration
	}
	now := s.clock.Now()
	for _, record := range message.Records {
		if record.OpaqueType != 0 {
			receipt.Warnings = append(receipt.Warnings, fmt.Sprintf("preserved unknown record type %d", record.OpaqueType))
			continue
		}
		key := listeners.Key{Interface: message.Header.Interface, Group: record.Group.Unmap(), Receiver: message.Header.Receiver}
		if message.Header.Version == control.Version1 {
			key.Receiver = "legacy:" + message.Header.Interface
		}
		generation := message.Header.Generation
		if generation == 0 {
			generation = 1
		}
		if record.Type == control.RecordLeave {
			member, exists := s.Listeners.Get(key)
			if !exists {
				continue
			}
			if _, err := s.Queries.BeginLastMember(member, "explicit leave"); err != nil {
				return control.Receipt{}, err
			}
			receipt.Applied++
			continue
		}
		lease := record.Lease
		if lease <= 0 {
			lease = s.defaultLease
		}
		member, changed, err := s.Listeners.Apply(listeners.Upsert{Key: key, Generation: generation, QueryGeneration: message.Header.Generation, Sequence: message.Header.Sequence, ExpiresAt: now.Add(lease), At: now, Reason: listeners.ReasonRefreshed})
		if err != nil {
			return control.Receipt{}, err
		}
		current, hasCurrent := s.Filters.Rule(key)
		var currentPtr *filters.Rule
		if hasCurrent {
			currentPtr = &current
		}
		rule, err := filters.ApplyRecord(member, currentPtr, message.Header, record, now)
		if err != nil {
			return control.Receipt{}, err
		}
		if rule != nil {
			if _, err := s.Filters.Set(member, *rule); err != nil {
				return control.Receipt{}, err
			}
		}
		// A successful upsert may have changed membership, the lease, or this
		// receiver's source rule. Marking the bucket dirty is a cheap "may be
		// affected" hint; ComputeScopedPlan makes the authoritative decision by
		// comparing the resulting recipient set, so a refresh that leaves
		// eligibility unchanged still publishes nothing and burns no generation.
		s.markDirty(listeners.GroupScope{Interface: key.Interface, Group: key.Group})
		if changed {
			receipt.Applied++
		} else {
			receipt.Duplicate = true
		}
	}
	s.replay.Record(message.Header)
	// Any expiry-driven change held for this same instant is already in dirty, so
	// this single flush publishes exactly one generation per affected plan.
	if err := s.flushRefreshes(now); err != nil {
		return control.Receipt{}, err
	}
	s.pendingSince = time.Time{}
	return receipt, nil
}

// markDirty records one affected (interface, group) bucket. The map key
// coalesces repeated touches within the same transaction (and the same clock
// instant), so a rule switch and a coincident membership expiry on one bucket
// publish exactly one plan generation per source.
func (s *Service) markDirty(scope listeners.GroupScope) {
	if s.dirty == nil {
		s.dirty = make(map[listeners.GroupScope]struct{})
	}
	s.dirty[scope] = struct{}{}
}

// flushRefreshes turns dirty buckets into scoped plan rebuilds. For each dirty
// bucket only its currently published plan keys (interface/group/source) are
// rebuilt, reading just that group's active members through the listener index.
// Keys whose recipient set did not change consume no generation. A publication
// failure rolls that key's engine cache back and is collected; every other key
// still publishes, and the failed key keeps serving its previous generation.
func (s *Service) flushRefreshes(now time.Time) error {
	if len(s.dirty) == 0 {
		return nil
	}
	scopes := make([]listeners.GroupScope, 0, len(s.dirty))
	for scope := range s.dirty {
		scopes = append(scopes, scope)
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].Interface != scopes[j].Interface {
			return scopes[i].Interface < scopes[j].Interface
		}
		return scopes[i].Group.Compare(scopes[j].Group) < 0
	})
	var failures []error
	for _, scope := range scopes {
		// A bucket with no published plan has nothing to refresh; the next
		// datagram builds it on demand from current authoritative state.
		for _, planKey := range s.Plans.AffectedKeys(scope) {
			plan, changed := s.Filters.ComputeScopedPlan(planKey, s.Listeners, now)
			if !changed {
				continue
			}
			// Reserve the next generation only for a plan whose content changed.
			committed := s.Filters.CommitScopedPlan(plan)
			if err := s.Plans.Publish(committed); err != nil {
				// Publication rejected the new generation (e.g. an injected
				// fault). Roll the engine cache back so the previously published
				// plan remains the live generation and a later retry can still
				// detect the same content difference and republish.
				s.Filters.RollbackScopedPlan(planKey, committed.Generation)
				failures = append(failures, fmt.Errorf("refresh %s: %w", planKey.Source, err))
				continue
			}
			s.Filters.ClearRollback(planKey)
		}
	}
	clear(s.dirty)
	return errors.Join(failures...)
}

// Advance drives the query clock. Membership expiries that fire at this instant
// are recorded as pending refreshes rather than flushed immediately, so a
// control transaction arriving at the very same clock instant (a rule switch
// coinciding with an expiry) can merge with them into a single generation.
// Pending changes left over from a strictly earlier clock instant cannot gain a
// same-instant transaction anymore and are flushed at the top of this tick; an
// operational loop may also call FlushPending explicitly.
func (s *Service) Advance() []queries.Event {
	s.mu.Lock()
	now := s.clock.Now()
	// Publish any expiry-driven refresh deferred from a prior instant first.
	if !s.pendingSince.IsZero() && s.pendingSince.Before(now) {
		_ = s.flushRefreshes(now)
		s.pendingSince = time.Time{}
	}
	events := s.Queries.Advance()
	for _, event := range events {
		if event.Removed != nil {
			s.markDirty(listeners.GroupScope{Interface: event.Removed.Interface, Group: event.Removed.Group})
			s.pendingSince = now
		}
	}
	s.mu.Unlock()
	return events
}

// FlushPending publishes any refreshes deferred from a prior clock instant —
// used by operational loops that want expiries to become visible without
// waiting for the next clock tick. Control transactions flush automatically.
func (s *Service) FlushPending() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.dirty) == 0 {
		s.pendingSince = time.Time{}
		return nil
	}
	err := s.flushRefreshes(s.clock.Now())
	s.pendingSince = time.Time{}
	return err
}

func (s *Service) DecodeAndApply(frame []byte) (control.Receipt, error) {
	message, err := control.Decode(frame)
	if err != nil {
		return control.Receipt{}, err
	}
	return s.ApplyControl(message)
}

func (s *Service) PublishPlan(interfaceName string, group, source netip.Addr) (filters.Plan, error) {
	now := s.clock.Now()
	key := filters.PlanKey{Interface: interfaceName, Group: group.Unmap(), Source: source.Unmap()}
	// Read only this group's active members via the secondary index; the filter
	// engine applies the identical recipient pipeline as a full-table build.
	members := s.Listeners.ActiveGroup(listeners.GroupScope{Interface: interfaceName, Group: key.Group}, now)
	plan := s.Filters.BuildPlan(interfaceName, group, source, members, now)
	if err := s.Plans.Publish(plan); err != nil {
		return filters.Plan{}, err
	}
	return plan, nil
}

func (s *Service) Send(datagram forward.Datagram) (forward.Result, monitor.Report, error) {
	result, err := s.Forward.Forward(datagram)
	if err != nil {
		return result, monitor.Report{}, err
	}
	key := filters.PlanKey{Interface: datagram.Interface, Group: datagram.Group.Unmap(), Source: datagram.Source.Unmap()}
	plan, ok := s.Plans.Current(key)
	if !ok {
		return result, monitor.Report{}, errors.New("forwarded without observable plan")
	}
	report := s.Monitor.Reconcile(plan, datagram.ID, result.Receipts, s.Listeners.Active(datagram.Interface, s.clock.Now()))
	s.Ledger.Add(report)
	return result, report, nil
}

func (s *Service) RebuildPlans(sources []netip.Addr) ([]filters.Plan, error) {
	// Enumerate only populated (interface, group) buckets from the secondary
	// index instead of scanning every active member to rediscover groups.
	scopes := s.Listeners.ActiveGroups()
	plans := make([]filters.Plan, 0, len(scopes)*len(sources))
	for _, scope := range scopes {
		for _, source := range sources {
			plan, err := s.PublishPlan(scope.Interface, scope.Group, source)
			if err != nil {
				return nil, err
			}
			plans = append(plans, plan)
		}
	}
	return plans, nil
}
