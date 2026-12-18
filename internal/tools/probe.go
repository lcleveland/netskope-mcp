package tools

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

// probeTimeout bounds the whole startup probe: a slow tenant delays startup by
// at most this, and any tool still unanswered stays registered.
const probeTimeout = 20 * time.Second

// probeRoute is the read the startup probe sends for r, and whether a 404 from
// it means the route itself is missing (so the tool can only fail). ok is false
// for a tool with no safe read to probe; such a tool always stays registered.
func (r Resource) probeRoute() (path string, q url.Values, missing404 bool, ok bool) {
	switch {
	case r.Probe != "":
		return r.Probe, nil, !r.ProbeMissingOK, true
	case slices.Contains(r.Actions, ActionList):
		q = url.Values{}
		q.Set(r.limitParam(), "1")
		return r.Collection, q, true, true
	case r.Singleton && slices.Contains(r.Actions, ActionGet):
		return r.Collection, nil, true, true
	}
	return "", nil, false, false
}

// unavailable probes each resource once and returns the names of those this
// tenant cannot serve: the route is missing (404), or the module is unlicensed
// or outside the token's role (401/403). Anything else -- a timeout, a 5xx, a
// 429 -- keeps the tool, since a startup blip must not hide it for the whole
// session. If the tenant_info read itself fails, nothing is hidden: then the
// token or the network is at fault, not each module.
func unavailable(ctx context.Context, c *netskope.Client, rs []Resource, log *slog.Logger) map[string]bool {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if err := c.Do(ctx, http.MethodGet, "/api/v2/infrastructure/publishers", limitOne(), nil, nil); err != nil {
		log.Warn("tool probe skipped: baseline read failed, every tool stays registered", "err", err)
		return nil
	}

	var (
		mu     sync.Mutex
		hidden = map[string]bool{}
		wg     sync.WaitGroup
		sem    = make(chan struct{}, 8)
	)
	for _, r := range rs {
		path, q, missing404, ok := r.probeRoute()
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var apiErr *netskope.APIError
			if err := c.Do(ctx, http.MethodGet, path, q, nil, nil); !errors.As(err, &apiErr) {
				return
			}
			if apiErr.Status == 401 || apiErr.Status == 403 || (apiErr.Status == 404 && missing404) {
				log.Info("tool hidden: tenant cannot serve it", "tool", r.Name, "status", apiErr.Status)
				mu.Lock()
				hidden[r.Name] = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return hidden
}
