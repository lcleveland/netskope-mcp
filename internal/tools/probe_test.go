package tools

import (
	"context"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

func probeClient(t *testing.T, h http.HandlerFunc) *netskope.Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: srv.Client(), RateBurst: 1000})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUnavailable(t *testing.T) {
	status := map[string]int{
		"/api/v2/gone":           404, // route missing: hide
		"/api/v2/unlicensed":     403, // hide
		"/api/v2/flaky":          503, // keep
		"/api/v2/atp/reports/0":  404, // placeholder item: keep
		"/api/v2/atp2/reports/0": 401, // unlicensed: hide
	}
	c := probeClient(t, func(w http.ResponseWriter, r *http.Request) {
		if s := status[r.URL.Path]; s != 0 {
			w.WriteHeader(s)
			return
		}
		w.Write([]byte(`{"data":[]}`))
	})
	rs := []Resource{
		{Name: "ok", Collection: "/api/v2/ok", Actions: []Action{ActionList}},
		{Name: "gone", Collection: "/api/v2/gone", Actions: []Action{ActionList}},
		{Name: "unlicensed", Collection: "/api/v2/unlicensed", Singleton: true, Actions: []Action{ActionGet}},
		{Name: "flaky", Collection: "/api/v2/flaky", Actions: []Action{ActionList}},
		{Name: "atp", Collection: "/x", Probe: "/api/v2/atp/reports/0", ProbeMissingOK: true, Actions: []Action{ActionGet}},
		{Name: "atp2", Collection: "/x", Probe: "/api/v2/atp2/reports/0", ProbeMissingOK: true, Actions: []Action{ActionGet}},
		{Name: "updateonly", Collection: "/api/v2/gone", Singleton: true, Actions: []Action{ActionUpdate}},
		{Name: "createonly", Collection: "/api/v2/gone", Actions: []Action{ActionCreate}},
	}
	got := slices.Sorted(maps.Keys(unavailable(context.Background(), c, rs, slog.New(slog.DiscardHandler))))
	if want := []string{"atp2", "gone", "unlicensed"}; !slices.Equal(got, want) {
		t.Errorf("hidden = %v, want %v", got, want)
	}

	// A failing baseline means a bad token or network: hide nothing.
	bad := probeClient(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) })
	if h := unavailable(context.Background(), bad, rs, slog.New(slog.DiscardHandler)); len(h) != 0 {
		t.Errorf("baseline failed but hid %v", h)
	}
}
