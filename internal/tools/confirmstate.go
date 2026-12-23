package tools

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// confirmTTL is how long a confirmation stays valid.
const confirmTTL = 10 * time.Minute

// confirmKey signs request states. It lives as long as the process, so a
// restart only means asking again.
var confirmKey = func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return k
}()

// spentNonces holds answered request states until they expire, so one answer
// authorizes one call.
var spentNonces = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

var errUnbound = errors.New("not sent: the confirmation does not match this call (changed arguments, replayed, expired or missing); call again to be asked")

// callDigest is the tool name plus the arguments (action, id, body, query, or
// method/path/body for netskope_api) re-encoded with sorted keys, so the same
// call hashes the same however the client ordered its JSON.
func callDigest(req *mcp.CallToolRequest) (string, error) {
	var args any
	if len(req.Params.Arguments) > 0 {
		if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
			return "", err
		}
	}
	b, err := json.Marshal(args) // maps marshal with sorted keys
	if err != nil {
		return "", err
	}
	return req.Params.Name + "\x00" + string(b), nil
}

func signState(nonce, at, digest string) string {
	m := hmac.New(sha256.New, confirmKey)
	m.Write([]byte(nonce + "\x00" + at + "\x00" + digest))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// newState is nonce.unixtime.mac for this call.
func newState(req *mcp.CallToolRequest, now time.Time) (string, error) {
	digest, err := callDigest(req)
	if err != nil {
		return "", err
	}
	n := make([]byte, 16)
	if _, err := rand.Read(n); err != nil {
		return "", err
	}
	nonce, at := base64.RawURLEncoding.EncodeToString(n), strconv.FormatInt(now.Unix(), 10)
	return nonce + "." + at + "." + signState(nonce, at, digest), nil
}

// verifyState checks the echoed state belongs to this exact call, is fresh and
// unused, and spends it.
func verifyState(req *mcp.CallToolRequest, now time.Time) error {
	parts := strings.Split(req.Params.RequestState, ".")
	if len(parts) != 3 {
		return errUnbound
	}
	digest, err := callDigest(req)
	if err != nil {
		return errUnbound
	}
	if !hmac.Equal([]byte(parts[2]), []byte(signState(parts[0], parts[1], digest))) {
		return errUnbound
	}
	at, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Sub(time.Unix(at, 0)) > confirmTTL || time.Unix(at, 0).After(now.Add(time.Minute)) {
		return errUnbound
	}
	spentNonces.Lock()
	defer spentNonces.Unlock()
	for k, exp := range spentNonces.m {
		if now.After(exp) {
			delete(spentNonces.m, k)
		}
	}
	if _, used := spentNonces.m[parts[0]]; used {
		return errUnbound
	}
	spentNonces.m[parts[0]] = time.Unix(at, 0).Add(confirmTTL)
	return nil
}

// batches holds batch approvals: when the person ticks "batch", the same call
// on other objects (only id differs) goes ahead without asking until expiry.
var batches = struct {
	sync.Mutex
	m map[string]time.Time
}{m: map[string]time.Time{}}

// batchDigest is callDigest without the target id.
func batchDigest(req *mcp.CallToolRequest) (string, bool) {
	var args map[string]any
	if json.Unmarshal(req.Params.Arguments, &args) != nil {
		return "", false
	}
	delete(args, "id")
	b, err := json.Marshal(args)
	return req.Params.Name + "\x00" + string(b), err == nil
}

func grantBatch(req *mcp.CallToolRequest, now time.Time) {
	if d, ok := batchDigest(req); ok {
		batches.Lock()
		batches.m[d] = now.Add(confirmTTL)
		batches.Unlock()
	}
}

func batched(req *mcp.CallToolRequest, now time.Time) bool {
	d, ok := batchDigest(req)
	batches.Lock()
	defer batches.Unlock()
	return ok && now.Before(batches.m[d])
}
