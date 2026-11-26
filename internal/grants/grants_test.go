package grants

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/waynesun09/tmp-jira-gateway/internal/audit"
	"github.com/waynesun09/tmp-jira-gateway/internal/upstream"
)

const cloudID = "11111111-2222-3333-4444-555555555555"

// fakeProject is one project the fake Jira lists: key and the raw grant
// property ("" when the project has none).
type fakeProject struct {
	key, prop string
}

// fakeJira stands in for the project search: it paginates fakeProject
// like jira-props find walks them, and can be made to fail.
type fakeJira struct {
	mu       sync.Mutex
	calls    []string // raw query of each search call
	writes   int      // calls that asked for the write client
	fail     error    // when set, every call fails
	status   int      // when set, answered instead of a page
	body     string   // when set, answered instead of a page
	projects []fakeProject
	loop     bool // never mark isLast (a broken pagination)
}

func (f *fakeJira) Do(_ context.Context, write bool, _, _, rawQuery string, _ []byte) (*upstream.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, rawQuery)
	if write {
		f.writes++
	}
	if f.fail != nil {
		return nil, f.fail
	}
	if f.status != 0 {
		return &upstream.Result{Status: f.status}, nil
	}
	if f.body != "" {
		return &upstream.Result{Status: 200, Body: []byte(f.body)}, nil
	}
	q, _ := url.ParseQuery(rawQuery)
	startAt, _ := strconv.Atoi(q.Get("startAt"))
	maxResults, _ := strconv.Atoi(q.Get("maxResults"))
	propKey := q.Get("properties")
	// A broken pagination never marks isLast and keeps serving the same
	// page, so the walker's page bound is what stops it.
	if f.loop {
		startAt = 0
		maxResults = len(f.projects)
	}
	end := startAt + maxResults
	if end > len(f.projects) {
		end = len(f.projects)
	}
	var rows strings.Builder
	rows.WriteString(`{"isLast":`)
	if end >= len(f.projects) && !f.loop {
		rows.WriteString("true")
	} else {
		rows.WriteString("false")
	}
	rows.WriteString(`,"values":[`)
	for i := startAt; i < end; i++ {
		if i > startAt {
			rows.WriteString(",")
		}
		if f.projects[i].prop == "" {
			rows.WriteString(fmt.Sprintf(`{"key":%q}`, f.projects[i].key))
		} else {
			rows.WriteString(fmt.Sprintf(`{"key":%q,"properties":{%q:%s}}`, f.projects[i].key, propKey, f.projects[i].prop))
		}
	}
	rows.WriteString(`]}`)
	return &upstream.Result{Status: 200, Body: []byte(rows.String())}, nil
}

func (f *fakeJira) searchCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func prop(repo, id, owner, level string) string {
	return fmt.Sprintf(`{"repository":%q,"repository_id":%q,"repository_owner_id":%q,"level":%q}`, repo, id, owner, level)
}

func newFetcher[D Doer](f D) (*Fetcher, *bytes.Buffer) {
	var buf bytes.Buffer
	return NewFetcher(f, cloudID, "fullsend.gateway.grant", audit.New(&buf)), &buf
}

func TestFetchPaginationAndTable(t *testing.T) {
	f := &fakeJira{projects: []fakeProject{
		{"ABC", prop("o/one", "1", "9", "read")},
		{"DEF", ""},
		{"GHI", prop("o/one", "1", "9", "write")},
		{"JKL", prop("o/two", "2", "9", "read")},
	}}
	fetch, _ := newFetcher(f)
	store, stats, err := fetch.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Projects != 4 || stats.Grants != 2 || stats.Skipped != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	one := store.Lookup("o/one")
	if one == nil || !one.HasProject("ABC") || !one.CanWrite("GHI") || one.CanWrite("ABC") {
		t.Fatalf("o/one = %+v", one)
	}
	if store.Lookup("o/two") == nil || store.Lookup("o/none") != nil {
		t.Fatalf("table = %+v", store)
	}
	// The read client was used, with the find-style query.
	if f.writes != 0 {
		t.Fatalf("fetch used the write client %d times", f.writes)
	}
	if got := f.calls[0]; got != "maxResults=100&properties=fullsend.gateway.grant&startAt=0" {
		t.Fatalf("query = %q", got)
	}
	if store.Len() != 2 {
		t.Fatalf("store holds %d grants", store.Len())
	}
	// All lists every grant, sorted by repository.
	all := store.All()
	if len(all) != 2 || all[0].Repository != "o/one" || all[1].Repository != "o/two" {
		t.Fatalf("All = %+v", all)
	}
}

func TestFetchWalksPages(t *testing.T) {
	// The search returns at most 100 projects per page; simulate a walk
	// by answering pages of 2 through a wrapping fake.
	w := &wrapJira{page: 2, inner: fakeJira{projects: []fakeProject{
		{"ABC", prop("o/one", "1", "9", "read")},
		{"DEF", prop("o/one", "1", "9", "write")},
		{"GHI", prop("o/two", "2", "9", "read")},
	}}}
	fetch, _ := newFetcher(w)
	store, _, err := fetch.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(w.seenStartAt) != 2 || w.seenStartAt[0] != 0 || w.seenStartAt[1] != 2 {
		t.Fatalf("startAt values = %v", w.seenStartAt)
	}
	if store.Len() != 2 {
		t.Fatalf("store = %d grants", store.Len())
	}
}

// wrapJira answers pages of two from three projects, recording the
// startAt of each call.
type wrapJira struct {
	page        int
	seenStartAt []int
	inner       fakeJira
}

func (w *wrapJira) Do(ctx context.Context, write bool, method, path, rawQuery string, body []byte) (*upstream.Result, error) {
	q, _ := url.ParseQuery(rawQuery)
	startAt, _ := strconv.Atoi(q.Get("startAt"))
	w.seenStartAt = append(w.seenStartAt, startAt)
	q.Set("maxResults", strconv.Itoa(w.page))
	return w.inner.Do(ctx, write, method, path, q.Encode(), body)
}

func TestFetchSkips(t *testing.T) {
	f := &fakeJira{projects: []fakeProject{
		{"ABC", prop("o/one", "1", "9", "read")},
		{"bad-key", prop("o/one", "1", "9", "read")}, // not a project key
		{"BCD", `"just a string"`},                   // not a JSON value
		{"CDE", `{"repository":"o/x"}`},              // wrong key set
		{"DEF", `{"repository":"o r","repository_id":"2","repository_owner_id":"9","level":"read"}`},                   // repository shape
		{"EFG", prop("o/one", "3", "9", "read")},                                                                       // ids conflict with ABC's grant for o/one
		{"FGH", `{"repository":"o/dup","repository_id":"1","repository_owner_id":"9","level":"read","level":"write"}`}, // duplicate key
		{"GHI", prop("o/two", "2", "9", "admin")},                                                                      // bad level
		{"HIJ", `{"repository":"o/three","repository_id":5,"repository_owner_id":"9","level":"read"}`},                 // numeric id
	}}
	fetch, logBuf := newFetcher(f)
	store, stats, err := fetch.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 8 {
		t.Fatalf("skipped = %d, want 8 (stats %+v)", stats.Skipped, stats)
	}
	if store.Lookup("o/one") == nil || !store.Lookup("o/one").HasProject("ABC") {
		t.Fatalf("the one good property was not served: %+v", store.Lookup("o/one"))
	}
	if store.Lookup("o/two") != nil || store.Lookup("o/three") != nil || store.Lookup("o/dup") != nil {
		t.Fatalf("bad properties granted: %+v", store)
	}
	// Each skip is logged with the project, and never a property value.
	logs := logBuf.String()
	if strings.Count(logs, "grants_skip") != 8 {
		t.Fatalf("skip logs = %d", strings.Count(logs, "grants_skip"))
	}
	if !strings.Contains(logs, "project EFG") || strings.Contains(logs, "o/dup") {
		t.Fatalf("skip log detail: %s", logs)
	}
}

func TestFetchMergesAndConflicts(t *testing.T) {
	f := &fakeJira{projects: []fakeProject{
		{"ABC", prop("o/one", "1", "9", "read")},
		{"DEF", prop("o/one", "1", "9", "write")}, // same repository, another project
		{"JKL", prop("o/one", "2", "9", "write")}, // repository_id conflicts: skipped
		{"MNO", prop("o/two", "1", "9", "read")},  // repository_id already used by o/one: skipped
	}}
	fetch, _ := newFetcher(f)
	store, stats, err := fetch.Fetch(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	one := store.Lookup("o/one")
	if one == nil || !one.HasProject("ABC") || !one.CanWrite("DEF") || one.CanWrite("ABC") || len(one.ProjectSet()) != 2 {
		t.Fatalf("o/one = %+v", one)
	}
	if stats.Skipped != 2 || stats.Grants != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	if store.Lookup("o/two") != nil {
		t.Fatal("conflicting repository_id granted")
	}
}

func TestFetchErrors(t *testing.T) {
	for name, c := range map[string]struct {
		setup func(*fakeJira)
		match error
	}{
		"transport":  {func(f *fakeJira) { f.fail = errors.New("boom") }, ErrFetchUpstream},
		"auth":       {func(f *fakeJira) { f.fail = upstream.ErrTokenRejected }, ErrFetchAuth},
		"status 403": {func(f *fakeJira) { f.status = 403 }, ErrFetchUpstream},
		"status 429": {func(f *fakeJira) { f.status = 429 }, ErrFetchUpstream},
		"status 500": {func(f *fakeJira) { f.status = 500 }, ErrFetchUpstream},
		"bad page":   {func(f *fakeJira) { f.body = `not json` }, ErrFetchBadPage},
		"endless": {func(f *fakeJira) {
			f.loop = true
			f.projects = []fakeProject{{"ABC", prop("o/one", "1", "9", "read")}}
		}, ErrFetchBadPage},
	} {
		f := &fakeJira{}
		c.setup(f)
		fetch, _ := newFetcher(f)
		if _, _, err := fetch.Fetch(context.Background()); !errors.Is(err, c.match) {
			t.Errorf("%s: err = %v, want %v", name, err, c.match)
		}
	}
}

func TestManagerStartFailClosed(t *testing.T) {
	f := &fakeJira{fail: errors.New("jira down")}
	fetch, _ := newFetcher(f)
	m := NewManager(fetch, 0, audit.New(io.Discard))
	if err := m.Start(context.Background()); err == nil {
		t.Fatal("startup fetch failure was not fatal")
	}
	if m.Len() != 0 {
		t.Fatal("a failed startup left grants installed")
	}
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition never held")
}

func TestManagerServesAndRefreshes(t *testing.T) {
	var buf bytes.Buffer
	log := audit.New(&buf)
	f := &fakeJira{projects: []fakeProject{{"ABC", prop("o/one", "1", "9", "read")}}}
	fetch := NewFetcher(f, cloudID, "fullsend.gateway.grant", log)
	m := NewManager(fetch, 10*time.Millisecond, log)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop()
	if m.Lookup("o/one") == nil {
		t.Fatal("startup grants not served")
	}
	// A hit triggers no fetch.
	before := f.searchCalls()
	m.Lookup("o/one")
	if f.searchCalls() != before {
		t.Fatal("a hit fetched")
	}
	// A refresh failure keeps the last good table.
	f.mu.Lock()
	calls := len(f.calls)
	f.fail = errors.New("jira down")
	f.mu.Unlock()
	waitFor(t, func() bool { return f.searchCalls() > calls })
	if m.Lookup("o/one") == nil {
		t.Fatal("failed refresh dropped the table")
	}
	// Once Jira answers again, the next refresh picks the change up.
	f.mu.Lock()
	f.fail = nil
	f.projects = []fakeProject{{"DEF", prop("o/one", "1", "9", "write")}}
	f.mu.Unlock()
	waitFor(t, func() bool { g := m.Lookup("o/one"); return g != nil && g.CanWrite("DEF") })
	if g := m.Lookup("o/one"); g == nil || !g.CanWrite("DEF") || g.HasProject("ABC") {
		t.Fatalf("refresh did not replace the table: %+v", g)
	}
	// After Stop the log is stable: the failure was logged, never a
	// property value.
	m.Stop()
	logs := buf.String()
	if !strings.Contains(logs, `"trigger":"startup"`) || !strings.Contains(logs, `"outcome":"unavailable"`) {
		t.Fatalf("grants_fetch log: %s", logs)
	}
	if strings.Contains(logs, "o/one") {
		t.Fatalf("grants_fetch log carries a property value: %s", logs)
	}
}

func TestManagerMissTriggersOneFetch(t *testing.T) {
	var buf bytes.Buffer
	log := audit.New(&buf)
	f := &fakeJira{projects: []fakeProject{{"ABC", prop("o/one", "1", "9", "read")}}}
	fetch := NewFetcher(f, cloudID, "fullsend.gateway.grant", log)
	m := NewManager(fetch, 0, log)
	m.missInterval, m.maxWait = 50*time.Millisecond, time.Second
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A miss outside the window fetches, and the lookup that started it
	// waits and sees the result.
	f.mu.Lock()
	f.projects = []fakeProject{{"ABC", prop("o/new", "2", "9", "write")}}
	f.mu.Unlock()
	m.mu.Lock()
	m.lastDone = time.Now().Add(-time.Hour)
	m.mu.Unlock()
	if g := m.Lookup("o/new"); g == nil || !g.CanWrite("ABC") {
		t.Fatalf("miss-triggered fetch did not serve: %+v", g)
	}
	// Misses inside the window fetch nothing: they answer nil at once.
	if g := m.Lookup("o/other"); g != nil {
		t.Fatal("ungranted repository found")
	}
	if n := f.searchCalls(); n != 2 {
		t.Fatalf("search calls = %d, want 2 (startup + one miss)", n)
	}
	if !strings.Contains(buf.String(), `"trigger":"miss"`) {
		t.Fatal("miss fetch not logged")
	}
}

func TestManagerConcurrentMissesShareOneFetch(t *testing.T) {
	var buf bytes.Buffer
	log := audit.New(&buf)
	// slow serves every page after a delay, so misses pile up on one
	// running fetch.
	slow := &slowJira{fakeJira: fakeJira{projects: []fakeProject{{"ABC", prop("o/one", "1", "9", "read")}}}, delay: 100 * time.Millisecond}
	fetch := NewFetcher(slow, cloudID, "fullsend.gateway.grant", log)
	m := NewManager(fetch, 0, log)
	m.missInterval, m.maxWait = time.Hour, time.Second
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	slow.mu.Lock()
	slow.projects = []fakeProject{{"ABC", prop("o/one", "1", "9", "write")}}
	slow.mu.Unlock()
	m.mu.Lock()
	m.lastDone = time.Now().Add(-time.Hour)
	m.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Lookup("o/none")
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("concurrent misses did not finish")
	}
	if n := slow.searchCalls(); n != 2 {
		t.Fatalf("search calls = %d, want 2 (startup + one shared miss)", n)
	}
}

type slowJira struct {
	fakeJira
	delay time.Duration
}

func (s *slowJira) Do(ctx context.Context, write bool, method, path, rawQuery string, body []byte) (*upstream.Result, error) {
	time.Sleep(s.delay)
	return s.fakeJira.Do(ctx, write, method, path, rawQuery, body)
}
