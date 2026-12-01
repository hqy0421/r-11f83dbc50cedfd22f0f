package filters

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"groupferry/listeners"
)

var (
	ErrMemberGeneration = errors.New("filter member generation does not match listener")
	ErrStaleRule        = errors.New("stale filter rule")
)

type Engine struct {
	mu             sync.RWMutex
	rules          map[listeners.Key]Rule
	planGeneration uint64
	lastPlans      map[PlanKey]Plan
	rollback       map[PlanKey]Plan
}

func NewEngine() *Engine {
	return &Engine{rules: make(map[listeners.Key]Rule), lastPlans: make(map[PlanKey]Plan)}
}

func (e *Engine) Set(member listeners.Member, rule Rule) (bool, error) {
	if rule.Key != member.Key {
		return false, errors.New("filter key differs from member key")
	}
	if rule.Mode != ModeInclude && rule.Mode != ModeExclude {
		return false, errors.New("unknown source filter mode")
	}
	if rule.MemberGeneration != member.Generation || rule.QueryGeneration < member.QueryGeneration {
		return false, ErrMemberGeneration
	}
	for _, source := range rule.Sources {
		if !source.IsValid() || source.IsMulticast() || source.IsUnspecified() {
			return false, fmt.Errorf("invalid filter source %s", source)
		}
	}
	rule.Sources = normalizeSources(rule.Sources)
	if rule.ChangedAt.IsZero() {
		rule.ChangedAt = time.Now().UTC()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	previous, exists := e.rules[rule.Key]
	if exists {
		if rule.MemberGeneration < previous.MemberGeneration ||
			(rule.MemberGeneration == previous.MemberGeneration && rule.QueryGeneration < previous.QueryGeneration) ||
			(rule.MemberGeneration == previous.MemberGeneration && rule.QueryGeneration == previous.QueryGeneration && rule.Sequence < previous.Sequence) {
			return false, ErrStaleRule
		}
		if equalRule(previous, rule) {
			return false, nil
		}
	}
	e.rules[rule.Key] = CloneRule(rule)
	return true, nil
}

func (e *Engine) Remove(key listeners.Key, generation uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	rule, exists := e.rules[key]
	if !exists || rule.MemberGeneration > generation {
		return false
	}
	delete(e.rules, key)
	return true
}

func (e *Engine) Rule(key listeners.Key) (Rule, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rule, ok := e.rules[key]
	return CloneRule(rule), ok
}

func (e *Engine) Rules() []Rule {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rules := make([]Rule, 0, len(e.rules))
	for _, rule := range e.rules {
		rules = append(rules, CloneRule(rule))
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Key.String() < rules[j].Key.String() })
	return rules
}

func (e *Engine) Verdict(member listeners.Member, source netip.Addr) Verdict {
	e.mu.RLock()
	rule, exists := e.rules[member.Key]
	e.mu.RUnlock()
	if !exists || rule.MemberGeneration != member.Generation || rule.QueryGeneration < member.QueryGeneration {
		return Verdict{
			Eligible: true, Reason: "any-source-member", RuleMode: ModeExclude,
			MemberGeneration: member.Generation, QueryGeneration: member.QueryGeneration,
		}
	}
	matched := contains(rule.Sources, source.Unmap())
	verdict := Verdict{
		RuleMode: rule.Mode, MatchedSource: matched, MemberGeneration: rule.MemberGeneration,
		QueryGeneration: rule.QueryGeneration, Sequence: rule.Sequence,
	}
	if rule.Mode == ModeInclude {
		verdict.Eligible = matched
		if matched {
			verdict.Reason = "included-source"
		} else {
			verdict.Reason = "source-not-in-include-set"
		}
	} else {
		verdict.Eligible = !matched
		if matched {
			verdict.Reason = "excluded-source"
		} else {
			verdict.Reason = "source-not-in-exclude-set"
		}
	}
	return verdict
}

// BuildPlan constructs a plan from a caller-supplied member slice and stores it
// as the latest plan for its key. nextPlanGeneration is the single source of
// generations: it is strictly greater than every generation handed out so far
// and also greater than the key's own previous generation, keeping both the
// global counter and per-key monotonicity intact on every build path.
func (e *Engine) BuildPlan(interfaceName string, group, source netip.Addr, members []listeners.Member, now time.Time) Plan {
	key := PlanKey{Interface: interfaceName, Group: group.Unmap(), Source: source.Unmap()}
	recipients := buildRecipients(interfaceName, key.Group, source, members, now, e.verdictFor)
	e.mu.Lock()
	generation := e.nextPlanGenerationLocked(key)
	plan := Plan{Generation: generation, BuiltAt: now.UTC(), Key: key, Recipients: recipients}
	e.lastPlans[key] = ClonePlan(plan)
	e.mu.Unlock()
	return plan
}

// nextPlanGenerationLocked hands out a generation that is both globally
// increasing and strictly above the key's current generation. The caller must
// hold e.mu.
func (e *Engine) nextPlanGenerationLocked(key PlanKey) uint64 {
	e.planGeneration++
	candidate := e.planGeneration
	if previous, ok := e.lastPlans[key]; ok && previous.Generation >= candidate {
		candidate = previous.Generation + 1
		e.planGeneration = candidate
	}
	return candidate
}

// ComputeScopedPlan rebuilds a single plan reading only the members of the
// plan's own (interface, group) bucket. The recipient/verdict/sort pipeline is
// exactly buildRecipients — the same function BuildPlan uses — so the result is
// byte-for-byte equivalent to a full BuildPlan over the whole interface, while
// never touching unrelated groups.
//
// It is a pure read: it neither advances the generation counter nor mutates the
// lastPlans cache. The caller commits the result with CommitScopedPlan only
// after the publication succeeds, so a failed publish leaves the old generation
// live and a retry still observes a real difference against the cached plan.
func (e *Engine) ComputeScopedPlan(key PlanKey, table *listeners.Table, now time.Time) (Plan, bool) {
	scope := listeners.GroupScope{Interface: key.Interface, Group: key.Group}
	members := table.ActiveGroup(scope, now)
	recipients := buildRecipients(key.Interface, key.Group, key.Source, members, now, e.verdictFor)
	e.mu.RLock()
	defer e.mu.RUnlock()
	// Generation advances only when the forwarding outcome changes — the set of
	// receivers and their eligibility. Verdict bookkeeping such as the control
	// sequence or query generation can move on an idempotent re-report without
	// altering who receives traffic, and must not publish a new plan.
	if previous, exists := e.lastPlans[key]; exists && recipientsEquivalent(previous.Recipients, recipients) {
		return ClonePlan(previous), false
	}
	return Plan{Generation: 0, BuiltAt: now.UTC(), Key: key, Recipients: recipients}, true
}

// recipientsEquivalent compares the forwarding outcome: receiver keys in order
// and each receiver's eligibility. It deliberately ignores non-routing verdict
// metadata (sequence, query generation, reason text) that does not change fan-out.
func recipientsEquivalent(left, right []Recipient) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i].Key != right[i].Key || left[i].Verdict.Eligible != right[i].Verdict.Eligible {
			return false
		}
	}
	return true
}

// CommitScopedPlan reserves the next generation and caches a computed plan.
// It uses the same global, per-key-monotonic allocator as BuildPlan, so on-
// demand builds and scoped refreshes can never hand out colliding or backwards
// generations. A content-equal plan never reaches here (ComputeScopedPlan
// reports changed=false), so every commit corresponds to a real fan-out change.
// Callers normally pair this with RollbackScopedPlan when publication fails.
func (e *Engine) CommitScopedPlan(plan Plan) Plan {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rememberRollbackLocked(plan.Key)
	committed := plan
	committed.Generation = e.nextPlanGenerationLocked(plan.Key)
	e.lastPlans[plan.Key] = ClonePlan(committed)
	return committed
}

// RollbackScopedPlan reverses a CommitScopedPlan whose publication failed: it
// restores the previously cached plan (or removes a brand-new key), but only if
// the failed generation is still the one cached. Per-key generation means no
// global counter needs unwinding. The live PlanStore therefore keeps serving
// the old generation and a later retry re-observes the same content difference.
func (e *Engine) RollbackScopedPlan(key PlanKey, failedGeneration uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	current, exists := e.lastPlans[key]
	if !exists || current.Generation != failedGeneration {
		return
	}
	if previous, had := e.rollback[key]; had {
		e.lastPlans[key] = previous
	} else {
		delete(e.lastPlans, key)
	}
	delete(e.rollback, key)
}

// ClearRollback discards the pre-commit snapshot after a successful publish.
func (e *Engine) ClearRollback(key PlanKey) {
	e.mu.Lock()
	delete(e.rollback, key)
	e.mu.Unlock()
}

// rememberRollback snapshots the cache entry a commit is about to overwrite.
func (e *Engine) rememberRollbackLocked(key PlanKey) {
	if previous, ok := e.lastPlans[key]; ok {
		if e.rollback == nil {
			e.rollback = make(map[PlanKey]Plan)
		}
		e.rollback[key] = ClonePlan(previous)
		return
	}
	delete(e.rollback, key)
}

// verdictFor is the locked-free verdict lookup passed into buildRecipients,
// keeping Engine.Verdict's single source of truth.
func (e *Engine) verdictFor(member listeners.Member, source netip.Addr) Verdict {
	return e.Verdict(member, source)
}

type verdictFunc func(listeners.Member, netip.Addr) Verdict

// buildRecipients is the shared plan-construction pipeline. Both the full
// BuildPlan and the scoped ComputeScopedPlan funnel through it, which is what
// makes their output identical for the same (interface, group, source).
func buildRecipients(interfaceName string, group, source netip.Addr, members []listeners.Member, now time.Time, decide verdictFunc) []Recipient {
	recipients := make([]Recipient, 0)
	for _, member := range members {
		if member.Key.Interface != interfaceName || member.Key.Group != group || !member.Active(now) {
			continue
		}
		verdict := decide(member, source)
		if verdict.Eligible {
			recipients = append(recipients, Recipient{Key: member.Key, Verdict: verdict})
		}
	}
	sort.Slice(recipients, func(i, j int) bool { return recipients[i].Key.Receiver < recipients[j].Key.Receiver })
	return recipients
}

func (e *Engine) Explain(interfaceName string, group, source netip.Addr, members []listeners.Member, now time.Time) []Recipient {
	result := make([]Recipient, 0)
	for _, member := range members {
		if member.Key.Interface != interfaceName || member.Key.Group != group.Unmap() {
			continue
		}
		verdict := e.Verdict(member, source)
		if !member.Active(now) {
			verdict.Eligible = false
			verdict.Reason = "member-expired"
		}
		result = append(result, Recipient{Key: member.Key, Verdict: verdict})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key.Receiver < result[j].Key.Receiver })
	return result
}

func (e *Engine) LastPlan(key PlanKey) (Plan, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	plan, ok := e.lastPlans[key]
	return ClonePlan(plan), ok
}

func equalRule(left, right Rule) bool {
	if left.Key != right.Key || left.MemberGeneration != right.MemberGeneration || left.QueryGeneration != right.QueryGeneration || left.Sequence != right.Sequence || left.Mode != right.Mode || len(left.Sources) != len(right.Sources) {
		return false
	}
	for i := range left.Sources {
		if left.Sources[i] != right.Sources[i] {
			return false
		}
	}
	return true
}

func contains(values []netip.Addr, target netip.Addr) bool {
	index := sort.Search(len(values), func(i int) bool { return values[i].Compare(target) >= 0 })
	return index < len(values) && values[index] == target
}
