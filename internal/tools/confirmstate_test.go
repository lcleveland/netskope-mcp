package tools

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func call(name string, args map[string]any, state string) *mcp.CallToolRequest {
	b, _ := json.Marshal(args)
	return &mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{Name: name, Arguments: b, RequestState: state}}
}

// An answer authorizes exactly the call it was asked for, once, for ten minutes.
func TestConfirmStateBinding(t *testing.T) {
	now := time.Now()
	args := map[string]any{"action": "delete", "id": "5"}
	state, err := newState(call("netskope_publishers", args, ""), now)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifyState(call("netskope_publishers", map[string]any{"action": "delete", "id": "6"}, state), now); err == nil {
		t.Error("changed arguments accepted")
	}
	if err := verifyState(call("netskope_private_apps", args, state), now); err == nil {
		t.Error("changed tool accepted")
	}
	if err := verifyState(call("netskope_publishers", args, ""), now); err == nil {
		t.Error("missing state accepted")
	}
	if err := verifyState(call("netskope_publishers", args, state), now.Add(11*time.Minute)); err == nil {
		t.Error("expired state accepted")
	}
	// Key order in the client's JSON does not matter.
	if err := verifyState(&mcp.CallToolRequest{Params: &mcp.CallToolParamsRaw{
		Name: "netskope_publishers", Arguments: json.RawMessage(`{"id":"5","action":"delete"}`), RequestState: state,
	}}, now); err != nil {
		t.Fatalf("matching retry refused: %v", err)
	}
	if err := verifyState(call("netskope_publishers", args, state), now); err == nil {
		t.Error("replay accepted")
	}
}
