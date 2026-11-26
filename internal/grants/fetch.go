package grants

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/waynesun09/tmp-jira-gateway/internal/audit"
	"github.com/waynesun09/tmp-jira-gateway/internal/config"
	"github.com/waynesun09/tmp-jira-gateway/internal/strictjson"
	"github.com/waynesun09/tmp-jira-gateway/internal/upstream"
)

// Fetch errors, mapped to fixed outcome words in the audit log.
var (
	// ErrFetchAuth: Atlassian refused the read client.
	ErrFetchAuth = errors.New("grants: the token endpoint refused the read client")
	// ErrFetchUpstream: the project search did not answer usefully
	// (transport error, timeout, 429, 5xx, a redirect, another status).
	ErrFetchUpstream = errors.New("grants: the project search did not answer")
	// ErrFetchBadPage: the search answered something unreadable.
	ErrFetchBadPage = errors.New("grants: the project search answered something unreadable")
)

// maxPages bounds the walk (100 projects per page, so 10,000 projects).
const maxPages = 100

// maxDetail clips a skip reason for the log, so a property value cannot
// put arbitrary text there.
const maxDetail = 160

// Doer sends a GET upstream; *upstream.Forwarder satisfies it.
type Doer interface {
	Do(ctx context.Context, write bool, method, path, rawQuery string, body []byte) (*upstream.Result, error)
}

// Fetcher walks the Jira project search for the grant property.
type Fetcher struct {
	up          Doer
	cloudID     string
	propertyKey string
	log         *audit.Logger
}

// NewFetcher returns a Fetcher scanning cloudID's project search with
// the read OAuth client.
func NewFetcher(up Doer, cloudID, propertyKey string, log *audit.Logger) *Fetcher {
	return &Fetcher{up: up, cloudID: cloudID, propertyKey: propertyKey, log: log}
}

// Stats counts one fetch's outcome.
type Stats struct {
	Projects int // projects the search listed
	Grants   int // grants in the resulting table
	Skipped  int // properties skipped as malformed or conflicting
}

// projectRow is one element of a search page's values: only the key and
// the requested property are read.
type projectRow struct {
	Key        string                     `json:"key"`
	Properties map[string]json.RawMessage `json:"properties"`
}

// searchPage is one project/search answer. The envelope is Jira
// response data (read with encoding/json, like every other Jira
// answer); each property value is security-relevant configuration and
// is parsed again, strictly, on its own.
type searchPage struct {
	IsLast bool         `json:"isLast"`
	Values []projectRow `json:"values"`
}

// Fetch walks every project the read client can browse, reads the grant
// property from each, and returns the grant table they define. A
// project whose property is malformed, or conflicts with another
// project's grant for the same repository, is skipped and counted in
// Stats.Skipped — one project's misconfiguration denies only that
// project, not the whole table. A project without the property grants
// nothing and is not a skip.
func (f *Fetcher) Fetch(ctx context.Context) (*Store, Stats, error) {
	var stats Stats
	byRepo := map[string]*config.Grant{}
	idRepo := map[string]string{}
	startAt := 0
	for p := 0; ; p++ {
		if p >= maxPages {
			return nil, stats, fmt.Errorf("%w: more than %d pages", ErrFetchBadPage, maxPages)
		}
		q := url.Values{}
		q.Set("startAt", strconv.Itoa(startAt))
		q.Set("maxResults", "100")
		q.Set("properties", f.propertyKey)
		res, err := f.up.Do(ctx, false, http.MethodGet,
			"/ex/jira/"+f.cloudID+"/rest/api/3/project/search", q.Encode(), nil)
		if err != nil {
			if errors.Is(err, upstream.ErrTokenRejected) {
				return nil, stats, ErrFetchAuth
			}
			return nil, stats, ErrFetchUpstream
		}
		if res.Status != http.StatusOK {
			return nil, stats, fmt.Errorf("%w: status %d", ErrFetchUpstream, res.Status)
		}
		var pg searchPage
		if err := json.Unmarshal(res.Body, &pg); err != nil {
			return nil, stats, ErrFetchBadPage
		}
		for _, row := range pg.Values {
			stats.Projects++
			f.fold(byRepo, idRepo, row, &stats)
		}
		if pg.IsLast || len(pg.Values) == 0 {
			break
		}
		startAt += len(pg.Values)
	}
	gs := make([]*config.Grant, 0, len(byRepo))
	for _, g := range byRepo {
		gs = append(gs, g)
	}
	stats.Grants = len(gs)
	return NewStore(gs), stats, nil
}

// fold merges one search row into the table. The carrying project is
// the row's own key: a property can never grant another project.
func (f *Fetcher) fold(byRepo map[string]*config.Grant, idRepo map[string]string, row projectRow, stats *Stats) {
	skip := func(detail string) {
		stats.Skipped++
		if len(detail) > maxDetail {
			detail = detail[:maxDetail]
		}
		f.log.Event("WARNING", "grants_skip", detail)
	}
	if !config.ValidProjectKey(row.Key) {
		skip("project search returned a key that is not a project key")
		return
	}
	raw, ok := row.Properties[f.propertyKey]
	if !ok {
		return // no property: nothing to grant, not a skip
	}
	obj, err := strictjson.ParseObject(raw)
	if err != nil || len(obj) != 4 {
		skip("project " + row.Key + ": the property is not a grant value")
		return
	}
	repo, _ := obj["repository"].(string)
	repoID, _ := obj["repository_id"].(string)
	ownerID, _ := obj["repository_owner_id"].(string)
	level, _ := obj["level"].(string)
	g, err := config.NewGrant(repo, repoID, ownerID, f.cloudID, row.Key, level)
	if err != nil {
		skip("project " + row.Key + ": " + err.Error())
		return
	}
	if prev := byRepo[repo]; prev != nil {
		if prev.RepositoryID != repoID || prev.RepositoryOwnerID != ownerID {
			skip("project " + row.Key + ": repository ids conflict with another project's grant for " + repo)
			return
		}
		if err := prev.AddProject(row.Key, level); err != nil {
			skip("project " + row.Key + ": " + err.Error())
			return
		}
		return
	}
	if other, taken := idRepo[repoID]; taken && other != repo {
		skip("project " + row.Key + ": repository id already granted to " + other)
		return
	}
	byRepo[repo] = g
	idRepo[repoID] = repo
}
