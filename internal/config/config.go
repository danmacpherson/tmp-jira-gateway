// Package config loads and validates the gateway's single config file:
// settings plus the grant table.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"

	"github.com/waynesun09/tmp-jira-gateway/internal/strictjson"
)

// Defaults for unset settings.
const (
	DefaultIssuer           = "https://token.actions.githubusercontent.com"
	DefaultUpstreamBaseURL  = "https://api.atlassian.com"
	DefaultTokenURL         = "https://auth.atlassian.com/oauth/token"
	DefaultClockSkewSeconds = 30
	DefaultMaxRequestBytes  = 1 << 20
	DefaultMaxResponseBytes = 3 << 20
	DefaultPreflightCache   = 60
	maxClockSkewSeconds     = 120
	maxPreflightCache       = 300
	DefaultFilterSlots      = 2
	maxFilterSlots          = 16
	// Dynamic grants: how often the table fetched from Jira is
	// refreshed. 0 means the startup fetch only.
	DefaultGrantsRefresh = 300
	minGrantsRefresh     = 60
	maxGrantsRefresh     = 3600
)

// Grant levels.
const (
	LevelRead  = "read"
	LevelWrite = "write"
)

// Grant is one repository's access: its identity (all three values must
// match the caller's token), the Jira site, and the level (read or
// write) at which each project may be reached. Several entries for one
// repository in the config file — or properties on several Jira
// projects naming it — are merged into one Grant, so a repository may
// read one project and write another.
type Grant struct {
	Repository        string
	RepositoryID      string
	RepositoryOwnerID string
	CloudID           string

	projectLevel map[string]string
}

// GrantEntry is one grants-array element in the config file — one level
// applied to each of the entry's projects — and the shape /debug
// answers.
type GrantEntry struct {
	Repository        string   `json:"repository"`
	RepositoryID      string   `json:"repository_id"`
	RepositoryOwnerID string   `json:"repository_owner_id"`
	CloudID           string   `json:"cloudId"`
	Level             string   `json:"level"`
	Projects          []string `json:"projects"`
}

// UnmarshalJSON reads one grants-array element. Field validation
// happens once the whole file is parsed (Parse); unknown fields are
// refused here.
func (g *Grant) UnmarshalJSON(data []byte) error {
	var e GrantEntry
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return err
	}
	g.Repository, g.RepositoryID, g.RepositoryOwnerID, g.CloudID = e.Repository, e.RepositoryID, e.RepositoryOwnerID, e.CloudID
	g.projectLevel = make(map[string]string, len(e.Projects))
	for _, p := range e.Projects {
		g.projectLevel[p] = e.Level
	}
	return nil
}

// Entries returns the grant in wire form: one entry per level, projects
// sorted.
func (g *Grant) Entries() []GrantEntry {
	var out []GrantEntry
	for _, lvl := range []string{LevelRead, LevelWrite} {
		var ps []string
		for p, l := range g.projectLevel {
			if l == lvl {
				ps = append(ps, p)
			}
		}
		if len(ps) == 0 {
			continue
		}
		sort.Strings(ps)
		out = append(out, GrantEntry{
			Repository: g.Repository, RepositoryID: g.RepositoryID, RepositoryOwnerID: g.RepositoryOwnerID,
			CloudID: g.CloudID, Level: lvl, Projects: ps,
		})
	}
	return out
}

// NewGrant returns a Grant reaching one project at one level, after
// validating every field. It is the constructor behind both the config
// file's entries and the dynamic fetcher's Jira property values.
func NewGrant(repository, repositoryID, repositoryOwnerID, cloudID, project, level string) (*Grant, error) {
	g := &Grant{Repository: repository, RepositoryID: repositoryID, RepositoryOwnerID: repositoryOwnerID, CloudID: cloudID,
		projectLevel: map[string]string{project: level}}
	if err := g.validate(); err != nil {
		return nil, err
	}
	return g, nil
}

// AddProject reaches one more project at level. A project already
// reached at another level is a conflict; nothing is changed then.
func (g *Grant) AddProject(project, level string) error {
	if !projectKeyRe.MatchString(project) {
		return fmt.Errorf("%s: %q is not a project key", g.Repository, project)
	}
	if level != LevelRead && level != LevelWrite {
		return fmt.Errorf("%s: level must be read or write", g.Repository)
	}
	if prev, ok := g.projectLevel[project]; ok && prev != level {
		return fmt.Errorf("%s: project %s is granted at both levels", g.Repository, project)
	}
	g.projectLevel[project] = level
	return nil
}

func (g *Grant) validate() error {
	if !repoRe.MatchString(g.Repository) {
		return fmt.Errorf("%q is not owner/name", g.Repository)
	}
	if !digitsRe.MatchString(g.RepositoryID) || !digitsRe.MatchString(g.RepositoryOwnerID) {
		return fmt.Errorf("%s: repository_id and repository_owner_id must be digit strings", g.Repository)
	}
	if !cloudIDRe.MatchString(g.CloudID) {
		return fmt.Errorf("%s: cloudId is not a cloud id", g.Repository)
	}
	if len(g.projectLevel) == 0 {
		return fmt.Errorf("%s: at least one project is required", g.Repository)
	}
	for p, lvl := range g.projectLevel {
		if !projectKeyRe.MatchString(p) {
			return fmt.Errorf("%s: %q is not a project key", g.Repository, p)
		}
		if lvl != LevelRead && lvl != LevelWrite {
			return fmt.Errorf("%s: level must be read or write", g.Repository)
		}
	}
	return nil
}

// LevelFor returns the level project is granted at.
func (g *Grant) LevelFor(project string) (string, bool) {
	lvl, ok := g.projectLevel[project]
	return lvl, ok
}

// HasProject reports whether project is granted at any level.
func (g *Grant) HasProject(project string) bool {
	_, ok := g.projectLevel[project]
	return ok
}

// CanWrite reports whether project is granted at write level.
func (g *Grant) CanWrite(project string) bool { return g.projectLevel[project] == LevelWrite }

// HasWrite reports whether any project is granted at write level.
func (g *Grant) HasWrite() bool {
	for _, lvl := range g.projectLevel {
		if lvl == LevelWrite {
			return true
		}
	}
	return false
}

// ProjectSet returns a copy of the granted project keys, whatever their
// level.
func (g *Grant) ProjectSet() map[string]bool {
	set := make(map[string]bool, len(g.projectLevel))
	for p := range g.projectLevel {
		set[p] = true
	}
	return set
}

// ValidProjectKey reports whether s has the shape of a Jira project key.
func ValidProjectKey(s string) bool { return projectKeyRe.MatchString(s) }

// Config is the gateway's configuration. The OAuth client values are read
// from the four files named here (Secret Manager mounts), never from the
// config itself, flags or the environment.
type Config struct {
	// Listen is the listen address; empty means ":$PORT", or ":8080".
	Listen string `json:"listen"`

	Issuer           string `json:"issuer"`
	Audience         string `json:"audience"`
	ClockSkewSeconds int    `json:"clock_skew_seconds"`

	UpstreamBaseURL string `json:"upstream_base_url"`
	TokenURL        string `json:"token_url"`

	ReadClientIDFile      string `json:"read_client_id_file"`
	ReadClientSecretFile  string `json:"read_client_secret_file"`
	WriteClientIDFile     string `json:"write_client_id_file"`
	WriteClientSecretFile string `json:"write_client_secret_file"`

	MaxRequestBytes  int64 `json:"max_request_bytes"`
	MaxResponseBytes int64 `json:"max_response_bytes"`

	// PreflightCacheSeconds is how long a successful issue pre-flight
	// ("KEY-n is issue N in project P") is reused; 0 disables the cache.
	// Unset means DefaultPreflightCache.
	PreflightCacheSeconds *int `json:"preflight_cache_seconds"`

	// FilterSlots bounds how many responses are filtered (decoded and
	// re-encoded) at once; excess callers wait up to 5 s, then get 503.
	FilterSlots int `json:"filter_slots"`

	// Debug enables the /debug route: it answers the effective grant
	// table without authentication. A dev flag — the table names
	// repositories and projects, so leave it off anywhere untrusted.
	Debug bool `json:"debug"`

	// CloudID is the Jira site the dynamic grant fetch walks: required
	// with GrantsPropertyKey, refused without it.
	CloudID string `json:"cloud_id"`

	// GrantsPropertyKey, when set, names the Jira project entity
	// property that holds grant values: the grant table is then fetched
	// from Jira at startup (fail closed) and refreshed, instead of being
	// read from Grants.
	GrantsPropertyKey string `json:"grants_property_key"`

	// GrantsRefreshSeconds is how often the dynamic table is refreshed,
	// and the shortest window for a fetch a lookup miss triggers; 0
	// means the startup fetch only. Unset means DefaultGrantsRefresh.
	GrantsRefreshSeconds *int `json:"grants_refresh_seconds"`

	Grants []*Grant `json:"grants"`

	byRepo map[string]*Grant
}

// Lookup returns the grant for a repository name, or nil.
func (c *Config) Lookup(repository string) *Grant { return c.byRepo[repository] }

// All returns every grant, sorted by repository (the /debug view).
func (c *Config) All() []*Grant {
	out := append([]*Grant(nil), c.Grants...)
	sort.Slice(out, func(i, j int) bool { return out[i].Repository < out[j].Repository })
	return out
}

var (
	repoRe       = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
	digitsRe     = regexp.MustCompile(`^[0-9]{1,20}$`)
	cloudIDRe    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	projectKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
	// The dynamic grant property key, chosen by the operator (for
	// example fullsend.gateway.grant).
	grantsPropertyKeyRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)
)

// Load reads and validates the config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return Parse(data)
}

// Parse validates config data: strict JSON, no unknown fields. It makes
// no network call, so -check stays offline in dynamic mode too.
func Parse(data []byte) (*Config, error) {
	if _, err := strictjson.ParseObject(data); err != nil {
		return nil, fmt.Errorf("config: not a strict JSON object (duplicate keys, trailing data or bad syntax)")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if err := c.applyDefaultsAndValidate(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

func (c *Config) applyDefaultsAndValidate() error {
	if c.Issuer == "" {
		c.Issuer = DefaultIssuer
	}
	if c.UpstreamBaseURL == "" {
		c.UpstreamBaseURL = DefaultUpstreamBaseURL
	}
	if c.TokenURL == "" {
		c.TokenURL = DefaultTokenURL
	}
	if c.ClockSkewSeconds == 0 {
		c.ClockSkewSeconds = DefaultClockSkewSeconds
	}
	if c.MaxRequestBytes == 0 {
		c.MaxRequestBytes = DefaultMaxRequestBytes
	}
	if c.MaxResponseBytes == 0 {
		c.MaxResponseBytes = DefaultMaxResponseBytes
	}
	if c.PreflightCacheSeconds == nil {
		d := DefaultPreflightCache
		c.PreflightCacheSeconds = &d
	}
	if *c.PreflightCacheSeconds < 0 || *c.PreflightCacheSeconds > maxPreflightCache {
		return fmt.Errorf("preflight_cache_seconds must be between 0 and %d", maxPreflightCache)
	}
	if c.FilterSlots == 0 {
		c.FilterSlots = DefaultFilterSlots
	}
	if c.FilterSlots < 1 || c.FilterSlots > maxFilterSlots {
		return fmt.Errorf("filter_slots must be between 1 and %d", maxFilterSlots)
	}
	if c.Audience == "" {
		return fmt.Errorf("audience is required")
	}
	if c.ClockSkewSeconds < 0 || c.ClockSkewSeconds > maxClockSkewSeconds {
		return fmt.Errorf("clock_skew_seconds must be between 0 and %d", maxClockSkewSeconds)
	}
	if c.MaxRequestBytes < 0 || c.MaxResponseBytes < 0 {
		return fmt.Errorf("size limits must be positive")
	}
	for name, u := range map[string]string{"issuer": c.Issuer, "upstream_base_url": c.UpstreamBaseURL, "token_url": c.TokenURL} {
		if err := checkURL(u); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}

	dynamic := c.GrantsPropertyKey != ""
	if dynamic {
		if !cloudIDRe.MatchString(c.CloudID) {
			return fmt.Errorf("cloud_id is required with grants_property_key")
		}
		if !grantsPropertyKeyRe.MatchString(c.GrantsPropertyKey) {
			return fmt.Errorf("grants_property_key is not a property key")
		}
	} else {
		if c.CloudID != "" {
			return fmt.Errorf("cloud_id is only used with grants_property_key")
		}
		if c.GrantsRefreshSeconds != nil {
			return fmt.Errorf("grants_refresh_seconds is only used with grants_property_key")
		}
	}
	if c.GrantsRefreshSeconds == nil {
		d := DefaultGrantsRefresh
		c.GrantsRefreshSeconds = &d
	}
	if r := *c.GrantsRefreshSeconds; r != 0 && (r < minGrantsRefresh || r > maxGrantsRefresh) {
		return fmt.Errorf("grants_refresh_seconds must be 0 or between %d and %d", minGrantsRefresh, maxGrantsRefresh)
	}

	if dynamic && len(c.Grants) != 0 {
		return fmt.Errorf("grants: a static grants array and grants_property_key are mutually exclusive")
	}
	if !dynamic && len(c.Grants) == 0 {
		return fmt.Errorf("grants: at least one grant is required (or grants_property_key to fetch them from Jira)")
	}

	// Merge entries for one repository; a project reached at two
	// levels, or a repository_id shared by two repositories, is a
	// conflict.
	c.byRepo = map[string]*Grant{}
	ids := map[string]string{}
	merged := make([]*Grant, 0, len(c.Grants))
	for i, g := range c.Grants {
		if g == nil {
			return fmt.Errorf("grants[%d]: null", i)
		}
		if err := g.validate(); err != nil {
			return fmt.Errorf("grants[%d]: %w", i, err)
		}
		if other, ok := ids[g.RepositoryID]; ok && other != g.Repository {
			return fmt.Errorf("grants[%d]: repository_id already granted to %s", i, other)
		}
		if prev := c.byRepo[g.Repository]; prev != nil {
			if prev.RepositoryID != g.RepositoryID || prev.RepositoryOwnerID != g.RepositoryOwnerID || prev.CloudID != g.CloudID {
				return fmt.Errorf("grants[%d] (%s): ids or cloud id differ between entries for one repository", i, g.Repository)
			}
			for p, lvl := range g.projectLevel {
				if err := prev.AddProject(p, lvl); err != nil {
					return fmt.Errorf("grants[%d]: %w", i, err)
				}
			}
			continue
		}
		c.byRepo[g.Repository] = g
		ids[g.RepositoryID] = g.Repository
		merged = append(merged, g)
	}
	c.Grants = merged

	// The read client serves every read route and the dynamic fetch;
	// the write client is needed only when some project is writable.
	needRead := dynamic || len(c.byRepo) > 0
	needWrite := false
	for _, g := range c.byRepo {
		if g.HasWrite() {
			needWrite = true
			break
		}
	}
	if needRead && (c.ReadClientIDFile == "" || c.ReadClientSecretFile == "") {
		return fmt.Errorf("read_client_id_file and read_client_secret_file are required (every read route and the dynamic fetch use the read client)")
	}
	if needWrite && (c.WriteClientIDFile == "" || c.WriteClientSecretFile == "") {
		return fmt.Errorf("write_client_id_file and write_client_secret_file are required with a write grant")
	}
	return nil
}

// checkURL requires https, or http on a loopback host (tests only).
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("not a plain absolute URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	h := u.Hostname()
	if u.Scheme == "http" && (h == "127.0.0.1" || h == "localhost" || h == "::1") {
		return nil
	}
	return fmt.Errorf("must use https")
}
