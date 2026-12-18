// Package tools registers the MCP tool surface over the Netskope client.
//
// Most Netskope resources are the same CRUD shape over a different path, so they
// are described as data (a []Resource table) and share one handler. That keeps
// the tool count at roughly one per resource instead of one per endpoint+verb:
// a model picks well from ~20 well-described tools and poorly from ~90.
package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

// Action is the operation a resource tool performs.
type Action string

const (
	ActionList   Action = "list"
	ActionGet    Action = "get"
	ActionCreate Action = "create"
	ActionUpdate Action = "update"
	ActionDelete Action = "delete"
	// ActionDeploy pushes pending edits live (POST {collection}/deploy). Many
	// Netskope profiles do nothing to traffic until deployed.
	ActionDeploy Action = "deploy"
	// ActionRevert discards an object's pending edits (POST {item}/revert).
	ActionRevert Action = "revert"
	// ActionPatchValues appends or removes entries (PATCH {item}/values): the
	// only route that edits a destination profile's values in place.
	ActionPatchValues Action = "patch_values"
	// ActionPolicyInUse asks which policies reference the objects named in
	// body.ids (POST {collection}/getpolicyinuse): a read, for checking before delete.
	ActionPolicyInUse Action = "policy_in_use"
	// ActionReleases and ActionAlertsConfig read publisher-wide settings that
	// live beside the collection (GET {collection}/releases, /alertsconfiguration).
	ActionReleases     Action = "releases"
	ActionAlertsConfig Action = "alerts_config"
)

// Destructive reports whether an action can irreversibly remove tenant
// configuration. Only these are gated behind --allow-destructive.
func (a Action) Destructive() bool { return a == ActionDelete }

// Write reports whether an action changes tenant state at all. It drives the
// ReadOnlyHint annotation and the audit log line.
func (a Action) Write() bool {
	return !slices.Contains([]Action{ActionList, ActionGet, ActionPolicyInUse, ActionReleases, ActionAlertsConfig}, a)
}

// Input is the argument shape shared by every resource tool. The JSON schema the
// model sees is derived from this struct, then narrowed per tool so that the
// action enum lists only the actions that tool actually permits.
type Input struct {
	Action Action            `json:"action" jsonschema:"the operation to perform; see the tool description for which are available"`
	ID     string            `json:"id,omitempty" jsonschema:"the object id; required for get, update, delete and revert"`
	Body   map[string]any    `json:"body,omitempty" jsonschema:"a JSON object holding the fields to set; required for create, update and policy_in_use, optional for deploy"`
	Query  map[string]string `json:"query,omitempty" jsonschema:"extra query parameters such as fields, filter, limit or offset"`
}

// Resource describes one Netskope collection as a tool.
type Resource struct {
	// Name is the MCP tool name, e.g. "netskope_publishers".
	Name string
	// Group gates registration via --tool-groups.
	Group string
	// Title is the human-facing label.
	Title string
	// Description is the only specification the model gets for this resource:
	// say what it is, name the endpoint, and list the body fields that matter.
	Description string
	// Collection is the path of the collection, e.g. "/api/v2/infrastructure/publishers".
	Collection string
	// ItemPath builds the path for a single object. Nil means Collection/<id>.
	ItemPath func(id string) string
	// Actions are the actions this resource supports, before destructive filtering.
	Actions []Action
	// MaxItems caps how many records a list may return. Zero uses the default.
	MaxItems int
	// UpdateMethod overrides the verb used for update. Empty means PUT.
	// Netskope registers gateway routes per method+path, and the NPA policy
	// endpoints expose only PATCH at item level: a PUT there is a 404 from the
	// gateway, which reads as "no such rule" rather than "wrong verb".
	UpdateMethod string
	// LimitParam is the query parameter that bounds a list at the tenant. Zero
	// value means "limit"; the SCIM collections page with "count" instead, and
	// sending them "limit" bounds nothing at all.
	LimitParam string
	// Singleton marks a tenant-wide setting that lives at Collection itself and
	// has no id: get reads it and update writes it, both without `id`.
	Singleton bool
	// CreateArray sends the create body as a one-element array: the device
	// classification "upsert" routes take a list, and reject a bare object.
	CreateArray bool
	// GetQuery is sent on get unless the caller sets the same key: SCIM group
	// get omits `members` without `attributes=members` (Netskope change, EOS
	// 2026-03-31), and a get-modify-put would then wipe the member list.
	GetQuery map[string]string
	// NoConfirm skips the user confirmation on create/update: the writes here
	// are staged until deploy, or only submit something for Netskope's review.
	// Delete and deploy still confirm.
	NoConfirm bool
	// Probe is the GET the startup probe reads for a tool that has neither
	// list nor a singleton get. Empty means Collection for those, and no probe
	// (always registered) otherwise.
	Probe string
	// ProbeMissingOK says Probe names a placeholder item, so its 404 means
	// "no such item", not "no such route"; only 401/403 then hide the tool.
	ProbeMissingOK bool
}

// needsConfirm reports whether the user must approve an action first: deletes
// have no undo, and everything else here changes live traffic at once.
func (r Resource) needsConfirm(a Action) bool {
	return a.Destructive() || a == ActionDeploy || (a.Write() && !r.NoConfirm)
}

// subPath is an ItemPath for read tools whose `id` is a path below the
// collection (e.g. "agents/x/deployments"). Each segment is escaped, and empty,
// "." and ".." segments are dropped, so an id cannot climb out of the collection.
func subPath(collection string) func(string) string {
	return func(id string) string {
		p := collection
		for _, seg := range strings.Split(id, "/") {
			if seg != "" && seg != "." && seg != ".." {
				p += "/" + url.PathEscape(seg)
			}
		}
		return p
	}
}

func (r Resource) itemPath(id string) string {
	if r.ItemPath != nil {
		return r.ItemPath(id)
	}
	return strings.TrimRight(r.Collection, "/") + "/" + url.PathEscape(id)
}

// updateMethod is the verb for ActionUpdate, defaulting to PUT.
func (r Resource) updateMethod() string {
	if r.UpdateMethod != "" {
		return r.UpdateMethod
	}
	return http.MethodPut
}

// route maps an action onto an HTTP verb and path, and validates that the input
// carries what that action needs. Doing the validation here rather than trusting
// the schema matters: schema validation is advisory, and a client may skip it.
func (r Resource) route(in Input) (method, path string, body any, err error) {
	switch in.Action {
	case ActionList:
		return http.MethodGet, r.Collection, nil, nil
	case ActionGet:
		if r.Singleton {
			return http.MethodGet, r.Collection, nil, nil
		}
		if in.ID == "" {
			return "", "", nil, fmt.Errorf("action %q requires `id`", in.Action)
		}
		return http.MethodGet, r.itemPath(in.ID), nil, nil
	case ActionCreate:
		if len(in.Body) == 0 {
			return "", "", nil, fmt.Errorf("action %q requires `body`", in.Action)
		}
		if r.CreateArray {
			return http.MethodPost, r.Collection, []any{in.Body}, nil
		}
		return http.MethodPost, r.Collection, in.Body, nil
	case ActionUpdate:
		if len(in.Body) == 0 {
			return "", "", nil, fmt.Errorf("action %q requires `body`", in.Action)
		}
		if r.Singleton {
			return r.updateMethod(), r.Collection, in.Body, nil
		}
		if in.ID == "" {
			return "", "", nil, fmt.Errorf("action %q requires `id`", in.Action)
		}
		return r.updateMethod(), r.itemPath(in.ID), in.Body, nil
	case ActionDeploy:
		return http.MethodPost, strings.TrimRight(r.Collection, "/") + "/deploy", orEmpty(in.Body), nil
	case ActionRevert:
		if in.ID == "" {
			return "", "", nil, fmt.Errorf("action %q requires `id`", in.Action)
		}
		return http.MethodPost, r.itemPath(in.ID) + "/revert", orEmpty(in.Body), nil
	case ActionPatchValues:
		if in.ID == "" || len(in.Body) == 0 {
			return "", "", nil, fmt.Errorf("action %q requires `id` and `body`", in.Action)
		}
		return http.MethodPatch, r.itemPath(in.ID) + "/values", in.Body, nil
	case ActionPolicyInUse:
		if len(in.Body) == 0 {
			return "", "", nil, fmt.Errorf("action %q requires `body` such as {\"ids\": [123]}", in.Action)
		}
		return http.MethodPost, strings.TrimRight(r.Collection, "/") + "/getpolicyinuse", in.Body, nil
	case ActionReleases:
		return http.MethodGet, strings.TrimRight(r.Collection, "/") + "/releases", nil, nil
	case ActionAlertsConfig:
		return http.MethodGet, strings.TrimRight(r.Collection, "/") + "/alertsconfiguration", nil, nil
	case ActionDelete:
		if in.ID == "" {
			return "", "", nil, fmt.Errorf("action %q requires `id`", in.Action)
		}
		return http.MethodDelete, r.itemPath(in.ID), nil, nil
	}
	return "", "", nil, fmt.Errorf("unknown action %q", in.Action)
}

// call runs one resource action. allowed is the post-filter action list, closed
// over at registration time: this is the check that actually enforces
// --allow-destructive, because it cannot be talked around the way a prompt can.
func (r Resource) call(ctx context.Context, c *netskope.Client, allowed []Action, in Input) (any, error) {
	if !slices.Contains(allowed, in.Action) {
		return nil, fmt.Errorf("action %q is not enabled for %s; available actions are %s",
			in.Action, r.Name, joinActions(allowed))
	}
	method, path, body, err := r.route(in)
	if err != nil {
		return nil, err
	}

	q := url.Values{}
	for k, v := range in.Query {
		q.Set(k, v)
	}
	if in.Action == ActionList {
		applyListDefaults(q, r.limitParam(), r.maxItems())
	}
	if in.Action == ActionGet {
		for k, v := range r.GetQuery {
			if !q.Has(k) {
				q.Set(k, v)
			}
		}
	}

	var out any
	if err := c.Do(ctx, method, path, q, body, &out); err != nil {
		return nil, err
	}
	if in.Action == ActionList {
		return capResult(out, r.maxItems()), nil
	}
	// MCP requires structuredContent to be an object; a write can answer with a
	// bare array (urllist create) or scalar, and the client rejects the result.
	if _, ok := out.(map[string]any); !ok && out != nil {
		return map[string]any{"data": out}, nil
	}
	return out, nil
}

// orEmpty sends `{}` rather than no body, so deploy and revert always carry the
// JSON object their routes are declared to take.
func orEmpty(b map[string]any) map[string]any {
	if b == nil {
		return map[string]any{}
	}
	return b
}

func (r Resource) limitParam() string {
	if r.LimitParam != "" {
		return r.LimitParam
	}
	return "limit"
}

func (r Resource) maxItems() int {
	if r.MaxItems > 0 {
		return r.MaxItems
	}
	return defaultMaxItems
}

func joinActions(as []Action) string {
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = string(a)
	}
	return strings.Join(s, ", ")
}
