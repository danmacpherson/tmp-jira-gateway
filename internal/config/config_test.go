package config

import (
	"strings"
	"testing"
)

const good = `{
  "audience": "fullsend-jira-gateway-dev",
  "read_client_id_file": "/r/id", "read_client_secret_file": "/r/secret",
  "grants": [{"repository":"org/repo","repository_id":"1","repository_owner_id":"2","cloudId":"abc-123","level":"read","projects":["ABC"]}]
}`

func TestParseGood(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != DefaultIssuer || c.UpstreamBaseURL != DefaultUpstreamBaseURL || c.TokenURL != DefaultTokenURL {
		t.Fatalf("defaults not applied: %+v", c)
	}
	g := c.Lookup("org/repo")
	if g == nil || !g.HasProject("ABC") || g.HasProject("abc") || g.CanWrite("ABC") {
		t.Fatalf("grant = %+v", g)
	}
	if lvl, ok := g.LevelFor("ABC"); !ok || lvl != LevelRead {
		t.Fatalf("level for ABC: %q %v", lvl, ok)
	}
	if c.Lookup("org/other") != nil {
		t.Fatal("unknown repository found")
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"no audience":         strings.Replace(good, `"audience": "fullsend-jira-gateway-dev",`, "", 1),
		"unknown field":       strings.Replace(good, `"audience"`, `"audiance": "x", "audience"`, 1),
		"duplicate key":       strings.Replace(good, `"audience"`, `"audience": "x", "audience"`, 1),
		"http issuer":         strings.Replace(good, `"audience"`, `"issuer": "http://example.com", "audience"`, 1),
		"bad level":           strings.Replace(good, `"level":"read"`, `"level":"admin"`, 1),
		"numeric id":          strings.Replace(good, `"repository_id":"1"`, `"repository_id":1`, 1),
		"lowercase project":   strings.Replace(good, `["ABC"]`, `["abc"]`, 1),
		"no projects":         strings.Replace(good, `["ABC"]`, `[]`, 1),
		"bad cloud id":        strings.Replace(good, `"abc-123"`, `"abc/123"`, 1),
		"bad repository":      strings.Replace(good, `"org/repo"`, `"repo"`, 1),
		"write without files": strings.Replace(good, `"level":"read"`, `"level":"write"`, 1),
		"read without files":  strings.Replace(good, `"read_client_id_file": "/r/id", `, "", 1),
		"no grants":           `{"audience":"a","grants":[]}`,
		"trailing data":       good + ` {}`,
		"big skew":            strings.Replace(good, `"audience"`, `"clock_skew_seconds": 600, "audience"`, 1),
		"duplicate grant with other id": strings.Replace(good, `]
}`, `,{"repository":"org/repo","repository_id":"3","repository_owner_id":"2","cloudId":"abc-123","level":"read","projects":["ABC"]}]
}`, 1),
	}
	for name, s := range cases {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestEntriesMerged: several entries for one repository become one
// grant, per project and level.
func TestEntriesMerged(t *testing.T) {
	c, err := Parse([]byte(`{
	  "audience": "a",
	  "read_client_id_file": "/r/id", "read_client_secret_file": "/r/secret",
	  "write_client_id_file": "/w/id", "write_client_secret_file": "/w/secret",
	  "grants": [
	    {"repository":"o/r","repository_id":"1","repository_owner_id":"9","cloudId":"c1","level":"read","projects":["ABC"]},
	    {"repository":"o/r","repository_id":"1","repository_owner_id":"9","cloudId":"c1","level":"write","projects":["DEF"]},
	    {"repository":"o/r","repository_id":"1","repository_owner_id":"9","cloudId":"c1","level":"write","projects":["GHI"]},
	    {"repository":"o/s","repository_id":"2","repository_owner_id":"9","cloudId":"c1","level":"read","projects":["ABC"]}
	  ]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Grants) != 2 {
		t.Fatalf("grants = %d, want 2 (entries merged)", len(c.Grants))
	}
	r := c.Lookup("o/r")
	if !r.HasProject("ABC") || !r.CanWrite("DEF") || !r.CanWrite("GHI") || r.CanWrite("ABC") || !r.HasWrite() {
		t.Fatalf("merged grant = %+v", r)
	}
	s := c.Lookup("o/s")
	if s.HasWrite() {
		t.Fatalf("read-only grant reports a write project")
	}
	// An exact duplicate is idempotent.
	if _, err := Parse([]byte(`{
	  "audience": "a", "read_client_id_file": "/r/id", "read_client_secret_file": "/r/secret",
	  "grants": [
	    {"repository":"o/r","repository_id":"1","repository_owner_id":"9","cloudId":"c1","level":"read","projects":["ABC"]},
	    {"repository":"o/r","repository_id":"1","repository_owner_id":"9","cloudId":"c1","level":"read","projects":["ABC"]}
	  ]}`)); err != nil {
		t.Fatalf("duplicate entry rejected: %v", err)
	}
}

const dynamic = `{
  "audience": "a",
  "cloud_id": "abc-123",
  "grants_property_key": "fullsend.gateway.grant",
  "read_client_id_file": "/r/id", "read_client_secret_file": "/r/secret",
  "grants": []
}`

func TestDynamicMode(t *testing.T) {
	c, err := Parse([]byte(dynamic))
	if err != nil {
		t.Fatal(err)
	}
	if c.CloudID != "abc-123" || c.GrantsPropertyKey != "fullsend.gateway.grant" || len(c.Grants) != 0 {
		t.Fatalf("config = %+v", c)
	}
	if *c.GrantsRefreshSeconds != DefaultGrantsRefresh {
		t.Fatalf("refresh default = %d", *c.GrantsRefreshSeconds)
	}
	if c.Lookup("org/repo") != nil {
		t.Fatal("dynamic mode holds a static grant")
	}
	for name, r := range map[string]string{
		"0 (startup only)": "0",
		"60":               "60",
		"3600":             "3600",
	} {
		s := strings.Replace(dynamic, `"grants_property_key"`, `"grants_refresh_seconds": `+r+`, "grants_property_key"`, 1)
		if c, err := Parse([]byte(s)); err != nil || *c.GrantsRefreshSeconds != parseNum(r) {
			t.Errorf("%s: %v (got %d)", name, err, *c.GrantsRefreshSeconds)
		}
	}
}

func parseNum(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func TestDynamicModeRejects(t *testing.T) {
	cases := map[string]string{
		"no cloud id":        strings.Replace(dynamic, `"cloud_id": "abc-123",`, "", 1),
		"bad cloud id":       strings.Replace(dynamic, `"abc-123"`, `"abc/123"`, 1),
		"bad property key":   strings.Replace(dynamic, `fullsend.gateway.grant`, `fullsend gateway grant`, 1),
		"static grants too":  strings.Replace(dynamic, `"grants": []`, `"grants": [{"repository":"o/r","repository_id":"1","repository_owner_id":"2","cloudId":"abc-123","level":"read","projects":["ABC"]}]`, 1),
		"no read client":     strings.Replace(dynamic, `"read_client_id_file": "/r/id", `, "", 1),
		"refresh too small":  strings.Replace(dynamic, `"grants_property_key"`, `"grants_refresh_seconds": 30, "grants_property_key"`, 1),
		"refresh too big":    strings.Replace(dynamic, `"grants_property_key"`, `"grants_refresh_seconds": 3601, "grants_property_key"`, 1),
		"refresh negative":   strings.Replace(dynamic, `"grants_property_key"`, `"grants_refresh_seconds": -1, "grants_property_key"`, 1),
		"cloud id in static": strings.Replace(good, `"audience"`, `"cloud_id": "abc-123", "audience"`, 1),
		"refresh in static":  strings.Replace(good, `"audience"`, `"grants_refresh_seconds": 60, "audience"`, 1),
	}
	for name, s := range cases {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPreflightCacheSeconds(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil || *c.PreflightCacheSeconds != DefaultPreflightCache || c.MaxResponseBytes != DefaultMaxResponseBytes {
		t.Fatalf("defaults: %v %v", c, err)
	}
	c, err = Parse([]byte(strings.Replace(good, `"audience"`, `"preflight_cache_seconds": 0, "audience"`, 1)))
	if err != nil || *c.PreflightCacheSeconds != 0 {
		t.Fatalf("0 should disable the cache: %v", err)
	}
	for _, v := range []string{"-1", "301", `"60"`} {
		if _, err := Parse([]byte(strings.Replace(good, `"audience"`, `"preflight_cache_seconds": `+v+`, "audience"`, 1))); err == nil {
			t.Errorf("preflight_cache_seconds %s accepted", v)
		}
	}
}

func TestDebugField(t *testing.T) {
	c, err := Parse([]byte(good))
	if err != nil || c.Debug {
		t.Fatalf("debug default = %v (%v)", c.Debug, err)
	}
	if _, err := Parse([]byte(strings.Replace(good, `"audience"`, `"debug": true, "audience"`, 1))); err != nil {
		t.Fatalf("debug true rejected: %v", err)
	}
	if _, err := Parse([]byte(strings.Replace(good, `"audience"`, `"debug": "true", "audience"`, 1))); err == nil {
		t.Fatal("debug accepted a string")
	}
}

// TestNewGrantAndAddProject: the shared constructor for config entries
// and Jira property values.
func TestNewGrantAndAddProject(t *testing.T) {
	if _, err := NewGrant("o/r", "1", "2", "c1", "ABC", "read"); err != nil {
		t.Fatalf("good grant rejected: %v", err)
	}
	for _, c := range [][6]string{
		{"o r", "1", "2", "c1", "ABC", "read"},  // repository shape
		{"o/r", "x", "2", "c1", "ABC", "read"},  // repository_id
		{"o/r", "1", "x", "c1", "ABC", "read"},  // owner id
		{"o/r", "1", "2", "c 1", "ABC", "read"}, // cloud id
		{"o/r", "1", "2", "c1", "abc", "read"},  // project shape
		{"o/r", "1", "2", "c1", "ABC", "admin"}, // level
	} {
		if _, err := NewGrant(c[0], c[1], c[2], c[3], c[4], c[5]); err == nil {
			t.Errorf("accepted %v", c)
		}
	}
	g, err := NewGrant("o/r", "1", "2", "c1", "ABC", "read")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.AddProject("DEF", "write"); err != nil || !g.CanWrite("DEF") {
		t.Fatalf("AddProject: %v", err)
	}
	if err := g.AddProject("ABC", "write"); err == nil {
		t.Fatal("level conflict accepted")
	}
	if g.CanWrite("ABC") {
		t.Fatal("conflicting AddProject changed the level")
	}
	if err := g.AddProject("abc", "write"); err == nil {
		t.Fatal("bad project key accepted")
	}
	if err := g.AddProject("GHI", "admin"); err == nil {
		t.Fatal("bad level accepted")
	}
}
