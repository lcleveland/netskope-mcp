package tools

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

// Each event type must reach its own route; a wrong one is a bare 404 that
// reads like the tenant lacks the feature.
func TestSearchEventsPaths(t *testing.T) {
	var got string
	var gotQ url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotQ = r.URL.Path, r.URL.Query()
		w.Write([]byte(`{"result":[]}`))
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	c, err := netskope.New(netskope.Options{BaseURL: u, Token: "t", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for typ, want := range map[string]string{
		"clientstatus":   "/api/v2/events/datasearch/clientstatus",
		"alert":          "/api/v2/events/datasearch/alert",
		"audit":          "/api/v2/events/data/audit",
		"infrastructure": "/api/v2/events/data/infrastructure",
	} {
		if _, err := searchEvents(context.Background(), c, EventSearchInput{Type: typ}); err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if got != want {
			t.Errorf("%s searched %s, want %s", typ, got, want)
		}
	}
	if _, err := searchEvents(context.Background(), c, EventSearchInput{Type: "dataexport"}); err == nil {
		t.Error("unknown type accepted, want refused")
	}

	// audit filters by `type`, not JQL.
	if _, err := searchEvents(context.Background(), c, EventSearchInput{Type: "audit", AuditType: "admin"}); err != nil {
		t.Fatal(err)
	}
	if gotQ.Get("type") != "admin" || gotQ.Has("query") {
		t.Errorf("audit sent %v, want type=admin and no query", gotQ)
	}
	if _, err := searchEvents(context.Background(), c, EventSearchInput{Type: "audit", Query: "user eq 'a'"}); err == nil {
		t.Error("audit with a query accepted, want refused")
	}
	if _, err := searchEvents(context.Background(), c, EventSearchInput{Type: "alert", AuditType: "admin"}); err == nil {
		t.Error("audit_type on alert accepted, want refused")
	}
}
