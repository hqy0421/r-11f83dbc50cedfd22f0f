package listeners

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

var (
	ErrStaleGeneration = errors.New("stale member generation")
	ErrStaleSequence   = errors.New("stale control sequence")
	ErrStaleQuery      = errors.New("stale query generation")
)

type Observer func(Change)

// GroupScope identifies one (interface, group) membership bucket. It is the
// smallest unit a single receiver rule change can affect, and backs the
// secondary index used by scoped plan rebuilds so refreshing one receiver never
// scans membership of unrelated groups.
type GroupScope struct {
	Interface string
	Group     netip.Addr
}

type Table struct {
	mu          sync.RWMutex
	members     map[Key]Member
	groups      map[GroupScope]map[Key]struct{}
	revision    uint64
	changes     []Change
	observers   map[uint64]Observer
	nextWatcher uint64
	changeLimit int
}

func NewTable() *Table {
	return &Table{
		members:     make(map[Key]Member),
		groups:      make(map[GroupScope]map[Key]struct{}),
		observers:   make(map[uint64]Observer),
		changeLimit: 8192,
	}
}

type Upsert struct {
	Key             Key
	Generation      uint64
	QueryGeneration uint64
	Sequence        uint64
	ExpiresAt       time.Time
	At              time.Time
	Reason          ChangeReason
}

func (t *Table) Apply(upsert Upsert) (Member, bool, error) {
	if err := validateKey(upsert.Key); err != nil {
		return Member{}, false, err
	}
	if upsert.At.IsZero() {
		upsert.At = time.Now().UTC()
	}
	if upsert.Reason == "" {
		upsert.Reason = ReasonRefreshed
	}
	t.mu.Lock()
	previous, exists := t.members[upsert.Key]
	if exists {
		if upsert.Generation < previous.Generation {
			t.mu.Unlock()
			return cloneMember(previous), false, ErrStaleGeneration
		}
		if upsert.Generation == previous.Generation && upsert.Sequence < previous.LastSequence {
			t.mu.Unlock()
			return cloneMember(previous), false, ErrStaleSequence
		}
		if upsert.QueryGeneration < previous.QueryGeneration {
			t.mu.Unlock()
			return cloneMember(previous), false, ErrStaleQuery
		}
		if upsert.Generation == previous.Generation &&
			upsert.Sequence == previous.LastSequence &&
			upsert.QueryGeneration == previous.QueryGeneration {
			t.mu.Unlock()
			return cloneMember(previous), false, nil
		}
	}
	member := Member{
		Key:             upsert.Key,
		Generation:      upsert.Generation,
		QueryGeneration: upsert.QueryGeneration,
		ExpiresAt:       upsert.ExpiresAt,
		LastSequence:    upsert.Sequence,
		LastChangedAt:   upsert.At,
		Reason:          upsert.Reason,
	}
	if !exists && member.Reason == ReasonRefreshed {
		member.Reason = ReasonJoined
	}
	t.members[upsert.Key] = member
	t.indexSetLocked(upsert.Key)
	change := t.appendChangeLocked(upsert.At, upsert.Key, ptrIf(exists, previous), &member, member.Reason, upsert.Sequence, upsert.Generation)
	observers := t.copyObserversLocked()
	t.mu.Unlock()
	notify(observers, change)
	return cloneMember(member), true, nil
}

type Remove struct {
	Key             Key
	Generation      uint64
	QueryGeneration uint64
	Sequence        uint64
	At              time.Time
	Reason          ChangeReason
}

func (t *Table) Remove(remove Remove) (bool, error) {
	if remove.At.IsZero() {
		remove.At = time.Now().UTC()
	}
	if remove.Reason == "" {
		remove.Reason = ReasonExplicitLeave
	}
	t.mu.Lock()
	previous, exists := t.members[remove.Key]
	if !exists {
		t.mu.Unlock()
		return false, nil
	}
	if remove.Generation < previous.Generation {
		t.mu.Unlock()
		return false, ErrStaleGeneration
	}
	if remove.QueryGeneration < previous.QueryGeneration {
		t.mu.Unlock()
		return false, ErrStaleQuery
	}
	if remove.Generation == previous.Generation && remove.Sequence < previous.LastSequence {
		t.mu.Unlock()
		return false, ErrStaleSequence
	}
	delete(t.members, remove.Key)
	t.indexDeleteLocked(remove.Key)
	change := t.appendChangeLocked(remove.At, remove.Key, &previous, nil, remove.Reason, remove.Sequence, remove.Generation)
	observers := t.copyObserversLocked()
	t.mu.Unlock()
	notify(observers, change)
	return true, nil
}

// Expire deletes only the exact generation observed by the scheduler. A
// refresh that races with a due timer therefore cannot be removed by the old
// timer callback.
func (t *Table) Expire(key Key, memberGeneration, queryGeneration uint64, at time.Time) (bool, error) {
	t.mu.RLock()
	member, exists := t.members[key]
	t.mu.RUnlock()
	if !exists {
		return false, nil
	}
	if member.Generation != memberGeneration || member.QueryGeneration != queryGeneration {
		return false, nil
	}
	if member.ExpiresAt.IsZero() || at.Before(member.ExpiresAt) {
		return false, nil
	}
	return t.Remove(Remove{
		Key:             key,
		Generation:      memberGeneration,
		QueryGeneration: queryGeneration,
		Sequence:        member.LastSequence,
		At:              at,
		Reason:          ReasonLeaseExpired,
	})
}

func (t *Table) Get(key Key) (Member, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	member, ok := t.members[key]
	return cloneMember(member), ok
}

func (t *Table) Active(interfaceName string, at time.Time) []Member {
	t.mu.RLock()
	defer t.mu.RUnlock()
	members := make([]Member, 0)
	for _, member := range t.members {
		if (interfaceName == "" || member.Key.Interface == interfaceName) && member.Active(at) {
			members = append(members, cloneMember(member))
		}
	}
	SortMembers(members)
	return members
}

// ActiveGroup returns only the active members of one (interface, group) bucket.
// It is the scoped counterpart of Active: a single-receiver rule refresh reads
// just this bucket instead of every group on the interface.
func (t *Table) ActiveGroup(scope GroupScope, at time.Time) []Member {
	t.mu.RLock()
	defer t.mu.RUnlock()
	keys := t.groups[scope]
	members := make([]Member, 0, len(keys))
	for key := range keys {
		member, exists := t.members[key]
		if exists && member.Active(at) {
			members = append(members, cloneMember(member))
		}
	}
	SortMembers(members)
	return members
}

// ActiveGroups enumerates the (interface, group) buckets that currently hold at
// least one member. It lets a rebuild iterate only populated groups rather than
// scanning the whole membership table.
func (t *Table) ActiveGroups() []GroupScope {
	t.mu.RLock()
	defer t.mu.RUnlock()
	scopes := make([]GroupScope, 0, len(t.groups))
	for scope, keys := range t.groups {
		if len(keys) > 0 {
			scopes = append(scopes, scope)
		}
	}
	sort.Slice(scopes, func(i, j int) bool {
		if scopes[i].Interface != scopes[j].Interface {
			return scopes[i].Interface < scopes[j].Interface
		}
		return scopes[i].Group.Compare(scopes[j].Group) < 0
	})
	return scopes
}

func (t *Table) indexSetLocked(key Key) {
	scope := GroupScope{Interface: key.Interface, Group: key.Group}
	if t.groups[scope] == nil {
		t.groups[scope] = make(map[Key]struct{})
	}
	t.groups[scope][key] = struct{}{}
}

func (t *Table) indexDeleteLocked(key Key) {
	scope := GroupScope{Interface: key.Interface, Group: key.Group}
	bucket := t.groups[scope]
	delete(bucket, key)
	if len(bucket) == 0 {
		delete(t.groups, scope)
	}
}

func (t *Table) rebuildIndexLocked() {
	t.groups = make(map[GroupScope]map[Key]struct{})
	for key := range t.members {
		t.indexSetLocked(key)
	}
}

func (t *Table) View(changeAfter uint64) View {
	t.mu.RLock()
	defer t.mu.RUnlock()
	view := View{Revision: t.revision, Members: make([]Member, 0, len(t.members))}
	for _, member := range t.members {
		view.Members = append(view.Members, cloneMember(member))
	}
	SortMembers(view.Members)
	for _, change := range t.changes {
		if change.Revision > changeAfter {
			view.Changes = append(view.Changes, cloneChange(change))
		}
	}
	return view
}

func (t *Table) Subscribe(observer Observer) func() {
	t.mu.Lock()
	t.nextWatcher++
	id := t.nextWatcher
	t.observers[id] = observer
	t.mu.Unlock()
	return func() {
		t.mu.Lock()
		delete(t.observers, id)
		t.mu.Unlock()
	}
}

func (t *Table) Replace(members []Member, revision uint64, at time.Time) error {
	next := make(map[Key]Member, len(members))
	for _, member := range members {
		if err := validateKey(member.Key); err != nil {
			return err
		}
		if _, duplicate := next[member.Key]; duplicate {
			return fmt.Errorf("duplicate member %s", member.Key)
		}
		next[member.Key] = cloneMember(member)
	}
	t.mu.Lock()
	t.members = next
	t.revision = revision
	t.changes = nil
	t.rebuildIndexLocked()
	t.mu.Unlock()
	return nil
}

func (t *Table) appendChangeLocked(at time.Time, key Key, before, after *Member, reason ChangeReason, sequence, generation uint64) Change {
	t.revision++
	change := Change{Revision: t.revision, At: at, Key: key, Before: before, After: after, Reason: reason, Sequence: sequence, Generation: generation}
	t.changes = append(t.changes, cloneChange(change))
	if len(t.changes) > t.changeLimit {
		t.changes = append([]Change(nil), t.changes[len(t.changes)-t.changeLimit:]...)
	}
	return change
}

func (t *Table) copyObserversLocked() []Observer {
	result := make([]Observer, 0, len(t.observers))
	for _, observer := range t.observers {
		result = append(result, observer)
	}
	return result
}

func notify(observers []Observer, change Change) {
	for _, observer := range observers {
		observer(cloneChange(change))
	}
}

func validateKey(key Key) error {
	if key.Interface == "" || key.Receiver == "" {
		return errors.New("member interface and receiver are required")
	}
	if !key.Group.IsValid() || !key.Group.IsMulticast() {
		return errors.New("member group must be multicast")
	}
	return nil
}

func ptrIf(ok bool, member Member) *Member {
	if !ok {
		return nil
	}
	copy := member
	return &copy
}
