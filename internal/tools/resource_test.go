package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/lcleveland/netskope-mcp/internal/config"
	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

func TestRoute(t *testing.T) {
	coll := Resource{Collection: "/api/v2/profiles/destinations", UpdateMethod: "PATCH"}
	single := Resource{Collection: "/api/v2/ips/allowlist", UpdateMethod: "PATCH", Singleton: true}
	body := map[string]any{"x": 1}

	for _, c := range []struct {
		r            Resource
		in           Input
		method, path string
	}{
		{coll, Input{Action: ActionDeploy}, "POST", "/api/v2/profiles/destinations/deploy"},
		{coll, Input{Action: ActionRevert, ID: "7"}, "POST", "/api/v2/profiles/destinations/7/revert"},
		{coll, Input{Action: ActionUpdate, ID: "7", Body: body}, "PATCH", "/api/v2/profiles/destinations/7"},
		{coll, Input{Action: ActionPatchValues, ID: "7", Body: body}, "PATCH", "/api/v2/profiles/destinations/7/values"},
		{single, Input{Action: ActionGet}, "GET", "/api/v2/ips/allowlist"},
		{Resource{Collection: "/c", CreateArray: true}, Input{Action: ActionCreate, Body: body}, "POST", "/c"},
		{single, Input{Action: ActionUpdate, Body: body}, "PATCH", "/api/v2/ips/allowlist"},
		{coll, Input{Action: ActionPolicyInUse, Body: body}, "POST", "/api/v2/profiles/destinations/getpolicyinuse"},
		{coll, Input{Action: ActionReleases}, "GET", "/api/v2/profiles/destinations/releases"},
		{coll, Input{Action: ActionAlertsConfig}, "GET", "/api/v2/profiles/destinations/alertsconfiguration"},
	} {
		m, p, _, err := c.r.route(c.in)
		if err != nil || m != c.method || p != c.path {
			t.Errorf("%s: got %s %s, %v; want %s %s", c.in.Action, m, p, err, c.method, c.path)
		}
	}

	for _, in := range []Input{
		{Action: ActionRevert},          // no id
		{Action: ActionUpdate, ID: "7"}, // no body
		{Action: ActionGet},             // collection get needs an id
		{Action: ActionPolicyInUse},     // needs body.ids
	} {
		if _, _, _, err := coll.route(in); err == nil {
			t.Errorf("%+v accepted, want refused", in)
		}
	}
	if _, _, b, _ := (Resource{Collection: "/c", CreateArray: true}).route(Input{Action: ActionCreate, Body: body}); len(b.([]any)) != 1 {
		t.Errorf("CreateArray body = %v, want a one-element array", b)
	}
	if !ActionDeploy.Write() || !ActionRevert.Write() || ActionDeploy.Destructive() {
		t.Error("deploy/revert must count as writes and not as destructive")
	}
	if ActionPolicyInUse.Write() || ActionReleases.Write() || ActionAlertsConfig.Write() {
		t.Error("policy_in_use/releases/alerts_config are reads")
	}
}

// A tool in a group --tool-groups does not know is a tool nobody can turn on.
func TestResourceTable(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range All() {
		if seen[r.Name] {
			t.Errorf("duplicate tool name %s", r.Name)
		}
		seen[r.Name] = true
		if !slices.Contains(config.Groups, r.Group) {
			t.Errorf("%s is in unknown group %q", r.Name, r.Group)
		}
	}
}

// MCP rejects a non-object structuredContent, and urllist create answers with a
// bare array: every non-list result has to come back as an object.
func TestCallWrapsNonObjectResults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`[{"id":16}]`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	r := Resource{Collection: "/c"}
	out, err := r.call(context.Background(), c, []Action{ActionCreate}, Input{Action: ActionCreate, Body: map[string]any{"name": "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := out.(map[string]any); !ok {
		t.Errorf("create result is %T, want an object", out)
	}
}

// SCIM group get must ask for members, or a get-modify-put empties the group;
// a caller's own value for the key still wins.
func TestCallGetQueryDefaults(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.Query().Get("attributes"))
		w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	r := Resource{Collection: "/c", GetQuery: map[string]string{"attributes": "members"}}
	all := []Action{ActionList, ActionGet}
	for _, in := range []Input{
		{Action: ActionGet, ID: "1"},
		{Action: ActionGet, ID: "1", Query: map[string]string{"attributes": "displayName"}},
		{Action: ActionList},
	} {
		if _, err := r.call(context.Background(), c, all, in); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"members", "displayName", ""}; !slices.Equal(got, want) {
		t.Errorf("attributes sent = %q, want %q", got, want)
	}
}

// SCIM membership edits and private-app partial updates go out as PATCH; a PUT
// there replaces the whole object, silently dropping members or app fields.
func TestPatchUpdates(t *testing.T) {
	want := map[string]bool{"netskope_scim_users": true, "netskope_scim_groups": true, "netskope_private_apps": true}
	for _, r := range All() {
		if !want[r.Name] {
			continue
		}
		delete(want, r.Name)
		if m, _, _, err := r.route(Input{Action: ActionUpdate, ID: "1", Body: map[string]any{"x": 1}}); err != nil || m != http.MethodPatch {
			t.Errorf("%s update = %s, %v; want PATCH", r.Name, m, err)
		}
	}
	if len(want) != 0 {
		t.Errorf("tools missing from the table: %v", want)
	}
}

// A path-shaped id stays inside its collection.
func TestSubPath(t *testing.T) {
	p := subPath("/api/v2/aicc/inventory")
	for id, want := range map[string]string{
		"mcp-servers/github/violations": "/api/v2/aicc/inventory/mcp-servers/github/violations",
		"../../scim/Users":              "/api/v2/aicc/inventory/scim/Users",
		"apps/a b?x":                    "/api/v2/aicc/inventory/apps/a%20b%3Fx",
	} {
		if got := p(id); got != want {
			t.Errorf("subPath(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestNeedsConfirm(t *testing.T) {
	live, staged := Resource{}, Resource{NoConfirm: true}
	for _, c := range []struct {
		r    Resource
		a    Action
		want bool
	}{
		{live, ActionUpdate, true},
		{live, ActionCreate, true},
		{live, ActionGet, false},
		{live, ActionPolicyInUse, false},
		{staged, ActionUpdate, false},
		{staged, ActionDelete, true}, // no undo once deployed
		{staged, ActionDeploy, true},
	} {
		if got := c.r.needsConfirm(c.a); got != c.want {
			t.Errorf("NoConfirm=%v %s: needsConfirm = %v, want %v", c.r.NoConfirm, c.a, got, c.want)
		}
	}
}
