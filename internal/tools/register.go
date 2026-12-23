package tools

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/lcleveland/netskope-mcp/internal/netskope"
)

// Options controls which tools get registered.
type Options struct {
	// AllowDestructive registers delete actions. Off by default.
	AllowDestructive bool
	// Groups limits registration to these tool groups. Empty means all.
	Groups []string
	// Probe reads each tool's route once at startup and leaves out the tools
	// this tenant cannot serve (see unavailable).
	Probe  bool
	Logger *slog.Logger
}

func (o Options) enabled(group string) bool {
	return len(o.Groups) == 0 || slices.Contains(o.Groups, group)
}

// All returns the full resource table.
func All() []Resource {
	var rs []Resource
	rs = append(rs, npaResources...)
	rs = append(rs, policyResources...)
	rs = append(rs, scimResources...)
	rs = append(rs, reportingResources...)
	rs = append(rs, steeringResources...)
	rs = append(rs, dlpResources...)
	rs = append(rs, incidentResources...)
	rs = append(rs, deviceResources...)
	rs = append(rs, ipsResources...)
	rs = append(rs, aigResources...)
	rs = append(rs, intelResources...)
	rs = append(rs, clientResources...)
	rs = append(rs, postureResources...)
	return rs
}

// Register adds every enabled tool to the server and reports how many it added.
func Register(s *mcp.Server, c *netskope.Client, o Options) (int, error) {
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	n := 0
	if o.enabled("core") {
		registerTenantInfo(s, c)
		registerAPI(s, c)
		n += 2
	}
	var rs []Resource
	for _, r := range All() {
		if o.enabled(r.Group) {
			rs = append(rs, r)
		}
	}
	var hidden map[string]bool
	if o.Probe {
		hidden = unavailable(context.Background(), c, rs, o.Logger)
	}
	for _, r := range rs {
		if hidden[r.Name] {
			continue
		}
		added, err := registerResource(s, c, r, o)
		if err != nil {
			return n, fmt.Errorf("registering %s: %w", r.Name, err)
		}
		n += added
	}
	if o.enabled("events") {
		n += registerEvents(s, c)
	}
	if o.enabled("intel") {
		registerURLLookup(s, c)
		n++
	}
	return n, nil
}

// registerResource is where --allow-destructive is enforced, and it is enforced
// three times over on purpose:
//
//  1. The action enum in the JSON schema omits the forbidden actions, so a
//     compliant client rejects the call before it is ever sent and the model's
//     own sampling is steered away from it.
//  2. The generated description lists only the permitted actions, so the model is
//     never told the capability exists. There is no instruction to argue with.
//  3. The handler closes over the filtered list and refuses anything outside it.
//
// Only (3) is load-bearing -- schema validation is advisory and a client may
// skip it -- but (1) and (2) are what stop the model from trying in the first
// place, which is the difference between a refusal the user sees and a refusal
// that never needed to happen.
//
// Each resource is split into two tools from the same code: r.Name holds the
// read actions and r.Name+"_write" the write actions (Action.Write), so a client
// can allow every tool and ask only on *_write. A tool with no actions left after
// filtering is not registered.
func registerResource(s *mcp.Server, c *netskope.Client, r Resource, o Options) (int, error) {
	actions := slices.Clone(r.Actions)
	if !o.AllowDestructive {
		actions = slices.DeleteFunc(actions, Action.Destructive)
	}
	writes := slices.DeleteFunc(slices.Clone(actions), func(a Action) bool { return !a.Write() })
	reads := slices.DeleteFunc(actions, Action.Write)
	read, write := r, r
	write.Name = r.Name + "_write"
	both := len(reads) > 0 && len(writes) > 0
	n := 0
	for _, t := range []struct {
		r       Resource
		actions []Action
		other   string
	}{{read, reads, write.Name}, {write, writes, read.Name}} {
		if len(t.actions) == 0 {
			// Registering a tool that can only fail would waste context in
			// every tools/list for no benefit.
			o.Logger.Debug("skipping tool with no enabled actions", "tool", t.r.Name)
			continue
		}
		other := ""
		if both {
			other = t.other
		}
		if err := addResourceTool(s, c, t.r, t.actions, other, o); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// addResourceTool registers one half of a resource. other names the sibling
// tool, if registered, so each description points at the other half.
func addResourceTool(s *mcp.Server, c *netskope.Client, r Resource, actions []Action, other string, o Options) error {
	schema, err := jsonschema.For[Input](nil)
	if err != nil {
		return fmt.Errorf("deriving input schema: %w", err)
	}
	prop, ok := schema.Properties["action"]
	if !ok || prop == nil {
		return fmt.Errorf("input schema has no `action` property")
	}
	prop.Enum = make([]any, len(actions))
	for i, a := range actions {
		prop.Enum[i] = string(a)
	}

	readOnly := !slices.ContainsFunc(actions, Action.Write)
	destructive := slices.ContainsFunc(actions, Action.Destructive)

	mcp.AddTool(s, &mcp.Tool{
		Name:        r.Name,
		Title:       r.Title,
		Description: r.Description + actionHelp(actions, other),
		InputSchema: schema,
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    readOnly,
			DestructiveHint: &destructive,
			OpenWorldHint:   ptr(true),
		},
	}, func(ctx context.Context, req *mcp.CallToolRequest, in Input) (*mcp.CallToolResult, any, error) {
		if slices.Contains(actions, in.Action) && r.needsConfirm(in.Action) {
			ask, err := confirm(req, confirmMessage(r, in))
			if err != nil {
				return &mcp.CallToolResult{
					IsError: true,
					Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
				}, nil, nil
			}
			if ask != nil {
				return ask, nil, nil
			}
		}
		out, err := r.call(ctx, c, actions, in)
		if err != nil {
			// A tenant-side failure is a result the model should see and reason
			// about, not a protocol error: return IsError rather than err, so the
			// 403-means-missing-grant hint actually reaches it.
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
			}, nil, nil
		}
		if in.Action.Write() {
			// Audit the fact of the write, never its body: bodies carry user
			// identities and policy internals.
			o.Logger.Info("netskope write",
				"tool", r.Name, "action", string(in.Action), "id", in.ID)
		}
		return nil, out, nil
	})
	return nil
}

// confirm asks the user, through MCP elicitation, to approve a write before it
// is sent. It returns the input-required result to send back, nil to go on, or
// an error when the user said no or the answer does not belong to this call.
// The SDK carries the round trip on both protocol versions (MRTR on 2026-07-28,
// a server-sent elicitation before it), re-calling the handler with the answer.
//
// A client that does not support elicitation gets the old behaviour: the write
// goes ahead, and the token's role stays the real gate.
//
// The SDK keeps nothing between rounds, so the answer is bound to the call: the
// request state signs the tool name and the canonical arguments with a nonce and
// a time (see confirmState), and a retry with other arguments, a replay, an
// expired or a missing state is refused before anything reaches Netskope.
func confirm(req *mcp.CallToolRequest, msg string) (*mcp.CallToolResult, error) {
	if req == nil || req.Params == nil {
		return nil, nil
	}
	if r, ok := req.Params.InputResponses[confirmID].(*mcp.ElicitResult); ok {
		if err := verifyState(req, time.Now()); err != nil {
			return nil, err
		}
		if r.Action != "accept" {
			return nil, fmt.Errorf("not sent: the user did not approve it (%s)", r.Action)
		}
		if r.Content["batch"] == true {
			grantBatch(req, time.Now())
		}
		return nil, nil
	}
	if req.Session == nil {
		return nil, nil
	}
	if ip := req.Session.InitializeParams(); ip == nil || ip.Capabilities == nil || ip.Capabilities.Elicitation == nil {
		return nil, nil
	}
	if batched(req, time.Now()) {
		return nil, nil
	}
	state, err := newState(req, time.Now())
	if err != nil {
		return nil, err
	}
	return &mcp.CallToolResult{
		InputRequests: mcp.InputRequestMap{confirmID: &mcp.ElicitParams{
			Mode:    "form",
			Message: msg,
			RequestedSchema: map[string]any{"type": "object", "properties": map[string]any{
				"batch": map[string]any{"type": "boolean", "default": false, "title": "Apply to the rest of this batch",
					"description": "For 10 minutes, the same action, reason and settings on other objects run without asking"},
			}},
		}},
		RequestState: state,
	}, nil
}

const confirmID = "confirm_write"

func confirmMessage(r Resource, in Input) string {
	msg := fmt.Sprintf("Allow %s %s", r.Name, in.Action)
	if in.ID != "" {
		msg += " on " + in.ID
	}
	msg += " in the Netskope tenant?"
	if r.NoConfirm && in.Action != ActionDeploy {
		return msg + " It is staged until the next deploy."
	}
	if in.Action.Destructive() {
		return msg + " It takes effect immediately and cannot be undone."
	}
	return msg + " It takes effect immediately."
}

func actionHelp(actions []Action, other string) string {
	var b strings.Builder
	b.WriteString("\n\nAvailable actions: ")
	b.WriteString(joinActions(actions))
	b.WriteString(".")
	write := slices.ContainsFunc(actions, Action.Write)
	switch {
	case other != "" && write:
		b.WriteString(" Read with " + other + ".")
	case other != "":
		b.WriteString(" Changes go through " + other + ".")
	}
	if write && !slices.ContainsFunc(actions, Action.Destructive) {
		b.WriteString(" Deleting through this server is disabled by the operator.")
	}
	return b.String()
}

func ptr[T any](v T) *T { return &v }
