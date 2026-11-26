// Package grants holds the grant table the gateway authorizes against.
//
// A static table comes from the config file. A dynamic one is harvested
// from a Jira site's project entity properties, the way jira-props find
// walks them: every project that carries the configured property grants
// its carrying project (never another one) to the repository the
// property names, at the level it names. The read OAuth client performs
// the walk, so the projects it can browse are exactly the projects
// whose properties can be harvested.
package grants

import (
	"context"
	"errors"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/waynesun09/tmp-jira-gateway/internal/audit"
	"github.com/waynesun09/tmp-jira-gateway/internal/config"
)

// MinFetchInterval is the shortest interval between fetches a lookup
// miss can trigger, so a flood of calls from ungranted repositories
// cannot turn the gateway into a Jira polling loop (the same bound the
// JWKS refetch uses).
const MinFetchInterval = 30 * time.Second

// MaxFetchWait bounds how long a lookup waits for a fetch another call
// already started.
const MaxFetchWait = 2 * time.Second

// fetchTimeout bounds one whole fetch, all pages.
const fetchTimeout = 60 * time.Second

// Store is one immutable grant table.
type Store struct {
	byRepo map[string]*config.Grant
}

// NewStore returns a Store holding gs.
func NewStore(gs []*config.Grant) *Store {
	s := &Store{byRepo: make(map[string]*config.Grant, len(gs))}
	for _, g := range gs {
		s.byRepo[g.Repository] = g
	}
	return s
}

// Lookup returns the grant for a repository, or nil.
func (s *Store) Lookup(repository string) *config.Grant {
	if s == nil {
		return nil
	}
	return s.byRepo[repository]
}

// Len returns the number of grants.
func (s *Store) Len() int {
	if s == nil {
		return 0
	}
	return len(s.byRepo)
}

// All returns every grant, sorted by repository.
func (s *Store) All() []*config.Grant {
	if s == nil {
		return nil
	}
	out := make([]*config.Grant, 0, len(s.byRepo))
	for _, g := range s.byRepo {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Repository < out[j].Repository })
	return out
}

// Manager serves grant lookups from a table fetched from Jira,
// refreshing it on a timer and, rate-limited, when a lookup misses. A
// failed refresh keeps the last good table; only the startup fetch is
// fatal. Miss-triggered fetches share the JWKS refetch discipline:
// concurrent misses join one fetch, no lock is held during it, and the
// window opens when an attempt completes.
type Manager struct {
	fetch   *Fetcher
	log     *audit.Logger
	refresh time.Duration // periodic interval; 0 disables it
	// missInterval is the shortest interval between miss-triggered
	// fetches; maxWait bounds a lookup's wait for a running fetch.
	// Both default to the exported constants and are fields for tests.
	missInterval time.Duration
	maxWait      time.Duration

	store atomic.Pointer[Store]

	mu       sync.Mutex
	lastDone time.Time     // end of the last completed fetch attempt
	inflight chan struct{} // closed when the running fetch ends

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewManager returns a Manager around fetch. refresh > 0 starts the
// periodic refresh in Start; 0 means the startup fetch only.
func NewManager(fetch *Fetcher, refresh time.Duration, log *audit.Logger) *Manager {
	return &Manager{fetch: fetch, log: log, refresh: refresh,
		missInterval: MinFetchInterval, maxWait: MaxFetchWait}
}

// Start fetches the table once — the gateway must not serve without it
// (fail closed) — and starts the periodic refresh when refresh > 0.
// Stop ends it. The loop runs on the caller's context, not on the
// fetch's timeout.
func (m *Manager) Start(ctx context.Context) error {
	fetchCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	store, stats, err := m.fetch.Fetch(fetchCtx)
	cancel()
	if err != nil {
		return err
	}
	m.store.Store(store)
	m.mu.Lock()
	m.lastDone = time.Now()
	m.mu.Unlock()
	m.log.GrantsFetch("startup", "ok", stats.Projects, stats.Grants, stats.Skipped)
	if m.refresh > 0 {
		loopCtx, cancel := context.WithCancel(ctx)
		m.cancel = cancel
		m.wg.Add(1)
		go m.loop(loopCtx)
	}
	return nil
}

// Stop ends the periodic refresh and waits for a running fetch to end.
func (m *Manager) Stop() {
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
}

func (m *Manager) loop(ctx context.Context) {
	defer m.wg.Done()
	t := time.NewTicker(m.refresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.start("refresh")
		}
	}
}

// Lookup returns the grant for repository, or nil. A miss starts a
// fetch when the rate limit allows one and no fetch is running, and
// waits a bounded time for one already running; the answer itself is
// always the current table's, never a guess.
func (m *Manager) Lookup(repository string) *config.Grant {
	if g := m.store.Load().Lookup(repository); g != nil {
		return g
	}
	ch := m.start("miss")
	if ch == nil {
		return nil
	}
	t := time.NewTimer(m.maxWait)
	defer t.Stop()
	select {
	case <-ch:
	case <-t.C:
	}
	return m.store.Load().Lookup(repository)
}

// Len returns the number of grants in the current table.
func (m *Manager) Len() int { return m.store.Load().Len() }

// All returns every grant in the current table, sorted by repository.
func (m *Manager) All() []*config.Grant { return m.store.Load().All() }

// start begins a fetch (reason: refresh or miss) unless one is running,
// and returns the channel closed when it ends. A miss within
// MinFetchInterval of the last completed attempt starts nothing: nil is
// returned. A refresh always starts, or joins the running fetch.
func (m *Manager) start(reason string) <-chan struct{} {
	m.mu.Lock()
	if ch := m.inflight; ch != nil {
		m.mu.Unlock()
		return ch
	}
	if reason == "miss" && !m.lastDone.IsZero() && time.Since(m.lastDone) < m.missInterval {
		m.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	m.inflight = ch
	m.mu.Unlock()

	// The fetch is detached from the lookup that started it: a caller
	// that disconnects must not cancel it after the window is spent.
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		m.runFetch(reason)
		m.mu.Lock()
		m.lastDone = time.Now()
		m.inflight = nil
		close(ch)
		m.mu.Unlock()
	}()
	return ch
}

// runFetch performs one fetch and installs the result on success. A
// failure keeps the last good table and is logged, never returned: only
// the startup fetch (in Start) is fatal.
func (m *Manager) runFetch(reason string) {
	ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
	defer cancel()
	store, stats, err := m.fetch.Fetch(ctx)
	if err != nil {
		outcome := "unavailable"
		switch {
		case errors.Is(err, ErrFetchAuth):
			outcome = "auth"
		case errors.Is(err, ErrFetchBadPage):
			outcome = "bad_response"
		}
		m.log.GrantsFetch(reason, outcome, stats.Projects, m.Len(), stats.Skipped)
		return
	}
	m.store.Store(store)
	m.log.GrantsFetch(reason, "ok", stats.Projects, stats.Grants, stats.Skipped)
}
