package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/netskope-mcp/internal/config"
	"github.com/lcleveland/netskope-mcp/internal/netskope"
	"github.com/lcleveland/netskope-mcp/internal/tools"
)

func testServer(t *testing.T, allowDestructive bool) *mcp.Server {
	t.Helper()
	return testServerWithGroups(t, config.Groups, allowDestructive)
}

func testServerWithGroups(t *testing.T, groups []string, allowDestructive bool) *mcp.Server {
	t.Helper()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":[]}`))
	}))
	t.Cleanup(fake.Close)

	u, err := url.Parse(fake.URL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: fake.Client(), RateBurst: 1000})
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{BaseURL: u, Groups: groups, AllowDestructive: allowDestructive, Path: "/mcp"}
	s, n, err := New(cfg, c, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no tools registered")
	}
	return s
}

func connect(t *testing.T, s *mcp.Server) *mcp.ClientSession {
	t.Helper()
	ct, st := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func TestToolsListed(t *testing.T) {
	cs := connect(t, testServer(t, false))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Tools) < 10 {
		t.Fatalf("expected the full tool surface, got %d", len(res.Tools))
	}
	var names []string
	for _, tool := range res.Tools {
		names = append(names, tool.Name)
	}
	for _, want := range []string{"netskope_tenant_info", "netskope_publishers", "netskope_event_search"} {
		if !strings.Contains(strings.Join(names, ","), want) {
			t.Errorf("missing tool %q; got %v", want, names)
		}
	}
}

// The security-critical test: with destructive actions off, "delete" must not
// appear in any advertised schema, and calling it must fail.
func TestDeleteNotAdvertisedWhenDisallowed(t *testing.T) {
	s := testServer(t, false)
	cs := connect(t, s)
	ctx := context.Background()

	res, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		schema := mustJSON(t, tool.InputSchema)
		if strings.Contains(schema, `"delete"`) {
			t.Errorf("tool %q advertises a delete action with allowDestructive=false: %s", tool.Name, schema)
		}
	}

	out, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "netskope_publishers_write",
		Arguments: map[string]any{"action": "delete", "id": "1"},
	})
	if err != nil {
		return // rejected at the protocol layer by schema validation: also fine
	}
	if !out.IsError {
		t.Fatal("delete succeeded with allowDestructive=false")
	}
}

func TestDeleteAdvertisedWhenAllowed(t *testing.T) {
	cs := connect(t, testServer(t, true))
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tool := range res.Tools {
		if tool.Name != "netskope_publishers_write" {
			continue
		}
		found = strings.Contains(mustJSON(t, tool.InputSchema), `"delete"`)
	}
	if !found {
		t.Fatal("delete was not advertised with allowDestructive=true")
	}
}

// mustJSON re-encodes whatever shape the schema arrived in over the wire.
func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The permission split Claude Code relies on (allow the read tools in
// claude_read_tools.json, prompt on *_write): with every write enabled, a tool that is not named
// *_write must be read-only, and one that can write must be named *_write.
func TestWriteToolsNamedWrite(t *testing.T) {
	res, err := connect(t, testServerWithGroups(t, config.Groups, true)).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var writes int
	var reads []string
	for _, tool := range res.Tools {
		isWrite := strings.HasSuffix(tool.Name, "_write")
		if isWrite {
			writes++
		} else {
			reads = append(reads, tool.Name)
		}
		if ro := tool.Annotations != nil && tool.Annotations.ReadOnlyHint; ro == isWrite {
			t.Errorf("%s: ReadOnlyHint=%v, but name ends in _write=%v", tool.Name, ro, isWrite)
		}
		var schema struct {
			Properties struct {
				Action struct{ Enum []tools.Action }
			}
		}
		if err := json.Unmarshal([]byte(mustJSON(t, tool.InputSchema)), &schema); err != nil {
			t.Fatal(err)
		}
		for _, a := range schema.Properties.Action.Enum {
			if a.Write() != isWrite {
				t.Errorf("%s offers action %q (write=%v)", tool.Name, a, a.Write())
			}
		}
	}
	if writes == 0 {
		t.Fatal("no _write tools registered with every write enabled")
	}
	checkReadTools(t, reads)
}

// The internetaccess API is still in development and has to be enabled per
// tenant by Netskope, so on most tenants those tools can only 403 -- the default
// configuration must not register them, and naming the group must.
func TestInternetAccessIsOptIn(t *testing.T) {
	const gated = "netskope_realtime_policy_rules"

	if names := toolNames(t, testServerWithGroups(t, config.DefaultGroups, false)); slices.Contains(names, gated) {
		t.Fatalf("%s was registered by the default tool groups %v", gated, config.DefaultGroups)
	}
	optedIn := append(slices.Clone(config.DefaultGroups), "internetaccess")
	if names := toolNames(t, testServerWithGroups(t, optedIn, false)); !slices.Contains(names, gated) {
		t.Fatalf("%s was not registered after opting in; got %v", gated, names)
	}
}

func toolNames(t *testing.T, s *mcp.Server) []string {
	t.Helper()
	res, err := connect(t, s).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(res.Tools))
	for i, tool := range res.Tools {
		names[i] = tool.Name
	}
	return names
}

// Writes ask the user first when the client can be asked: a decline sends
// nothing, an accept sends the write, and a client without elicitation keeps
// the old behaviour.
func TestWriteConfirmation(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name    string
		handler func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error)
		sent    bool
	}{
		{"decline", func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "decline"}, nil
		}, false},
		{"accept", func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{}}, nil
		}, true},
		{"no elicitation", nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var writes int
			fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes++
				}
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(`{"status":"success","data":{}}`))
			}))
			t.Cleanup(fake.Close)
			u, _ := url.Parse(fake.URL)
			nc, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: fake.Client(), RateBurst: 1000})
			if err != nil {
				t.Fatal(err)
			}
			s, _, err := New(&config.Config{BaseURL: u, Groups: config.Groups, Path: "/mcp"}, nc, nil)
			if err != nil {
				t.Fatal(err)
			}
			// In-memory negotiates 2026-07-28 (multi round-trip); the stateful
			// HTTP handler the daemon serves takes the server-initiated path.
			web := httptest.NewServer(Handler(&config.Config{Path: "/mcp"}, s, nil))
			t.Cleanup(web.Close)
			ct, st := mcp.NewInMemoryTransports()
			if _, err := s.Connect(ctx, st, nil); err != nil {
				t.Fatal(err)
			}
			for name, tr := range map[string]mcp.Transport{
				"memory": ct,
				"http":   &mcp.StreamableClientTransport{Endpoint: web.URL + "/mcp"},
			} {
				writes = 0
				cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"},
					&mcp.ClientOptions{ElicitationHandler: c.handler}).Connect(ctx, tr, nil)
				if err != nil {
					t.Fatal(err)
				}
				out, err := cs.CallTool(ctx, &mcp.CallToolParams{
					Name:      "netskope_ips_status_write",
					Arguments: map[string]any{"action": "update", "body": map[string]any{"web": false}},
				})
				cs.Close()
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if sent := writes > 0; sent != c.sent || out.IsError == c.sent {
					t.Fatalf("%s: writes=%d isError=%v, want sent=%v: %v", name, writes, out.IsError, c.sent, mustJSON(t, out.Content))
				}
			}
		})
	}
}

// A client cannot skip the question by sending an answer up front: without the
// signed request state from the server, nothing reaches Netskope.
func TestForgedConfirmationRefused(t *testing.T) {
	ctx := context.Background()
	var writes int
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"status":"success","data":{}}`))
	}))
	t.Cleanup(fake.Close)
	u, _ := url.Parse(fake.URL)
	nc, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: fake.Client(), RateBurst: 1000})
	if err != nil {
		t.Fatal(err)
	}
	s, _, err := New(&config.Config{BaseURL: u, Groups: config.Groups, Path: "/mcp"}, nc, nil)
	if err != nil {
		t.Fatal(err)
	}
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, &mcp.ClientOptions{
		ElicitationHandler: func(context.Context, *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			return &mcp.ElicitResult{Action: "accept", Content: map[string]any{}}, nil
		},
	}).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })

	out, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:           "netskope_ips_status_write",
		Arguments:      map[string]any{"action": "update", "body": map[string]any{"web": false}},
		InputResponses: mcp.InputResponseMap{"confirm_write": &mcp.ElicitResult{Action: "accept"}},
		RequestState:   "forged.0.x",
	})
	if err != nil {
		t.Fatal(err)
	}
	if writes != 0 || !out.IsError {
		t.Fatalf("forged confirmation: writes=%d isError=%v", writes, out.IsError)
	}
}
