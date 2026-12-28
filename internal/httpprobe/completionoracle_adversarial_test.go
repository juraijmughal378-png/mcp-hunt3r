package httpprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
)

type completionReq struct {
	ID     int `json:"id"`
	Params struct {
		Argument struct {
			Value string `json:"value"`
		} `json:"argument"`
		Context struct {
			Arguments map[string]string `json:"arguments"`
		} `json:"context"`
	} `json:"params"`
}

func completionClients(t *testing.T, url string) (*Client, *Client) {
	t.Helper()
	mk := func(auth string) *Client {
		c, err := New(url, map[string]string{"Authorization": auth}, authprobe.ProbePlan{
			Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
			Checks: []string{"completion-authz-oracle"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return mk("Bearer owner-a"), mk("Bearer attacker-b")
}

func ownedFor(typed string) []string {
	var out []string
	for _, c := range testCompletionCanaries {
		if strings.HasPrefix(c.Marker, typed) {
			out = append(out, c.Marker)
		}
	}
	return out
}

func replyValues(w http.ResponseWriter, id int, values []string, total int) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id,
		"result": map[string]any{"completion": map[string]any{
			"values": values, "total": total, "hasMore": total > len(values)}}})
}

func TestCompletionOracleOwnerErrorIsInconclusive(t *testing.T) {
	// Marker in an owner-side error is broken provisioning, not
	// proof of ownership — even if B would leak, no verdict.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		owned := ownedFor(req.Params.Argument.Value)
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") == "Bearer owner-a" && len(owned) > 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32603, "message": "boom " + owned[0]}})
			return
		}
		replyValues(w, req.ID, owned, len(owned))
	}))
	defer srv.Close()
	owner, attacker := completionClients(t, srv.URL)
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "inconclusive" || len(res.Findings) != 0 {
		t.Fatalf("owner-error: %+v", res)
	}
}

func TestCompletionOracleContextArguments(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Params.Context.Arguments["project"] != "alpha" {
			replyValues(w, req.ID, []string{}, 0)
			return
		}
		owned := ownedFor(req.Params.Argument.Value)
		replyValues(w, req.ID, owned, len(owned))
	}))
	defer srv.Close()
	owner, attacker := completionClients(t, srv.URL)
	// Without context the owner proof fails: inconclusive, honest.
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil || res.Verdict != "inconclusive" {
		t.Fatalf("no-context: %+v %v", res, err)
	}
	withCtx := make([]CompletionCanary, len(testCompletionCanaries))
	for i, c := range testCompletionCanaries {
		c.Context = map[string]string{"project": "alpha"}
		withCtx[i] = c
	}
	owner, attacker = completionClients(t, srv.URL)
	res, err = ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: withCtx})
	if err != nil || res.Verdict != "confirmed" {
		t.Fatalf("with-context leak: %+v %v", res, err)
	}
	// Context carrying the marker is refused: it goes to B too.
	bad := withCtx[0]
	bad.Context = map[string]string{"project": bad.Marker}
	if err := validateCompletionCanaries([]CompletionCanary{bad}); err == nil {
		t.Fatal("marker-bearing context accepted")
	}
}

func TestCompletionOracleUnicodeEscapedLeak(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		owned := ownedFor(req.Params.Argument.Value)
		w.Header().Set("Content-Type", "application/json")
		if len(owned) == 0 {
			replyValues(w, req.ID, []string{}, 0)
			return
		}
		// \u0063 = 'c': the marker with its first char escaped.
		escaped := "\\u0063" + owned[0][1:]
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"completion":{"values":[%q]}}}`,
			req.ID, escaped)
		// %q would double-escape; rewrite properly below if needed.
	}))
	defer srv.Close()
	// The handler above writes a literal backslash-u via %q, which
	// JSON-decodes to the six characters, not 'c'. Verify the probe
	// does NOT count that as the marker (no false confirm), then
	// check the true escape form through containsMarker directly.
	owner, attacker := completionClients(t, srv.URL)
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict == "confirmed" {
		t.Fatalf("literal backslash-u text must not confirm: %+v", res)
	}
	trueEscape := []byte(`{"result":{"completion":{"values":["\u0063anary-doc-alpha-0123456789"]}}}`)
	if !containsMarker(trueEscape, testCompletionCanaries[0].Marker) {
		t.Fatal("true unicode-escaped marker not detected")
	}
}

func TestCompletionOracleTotalDifferenceNeverConfirms(t *testing.T) {
	// B sees generic values with a huge total for the real prefix
	// and nothing for the control: metadata difference alone is
	// never a leak.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		typed := req.Params.Argument.Value
		if r.Header.Get("Authorization") == "Bearer owner-a" {
			owned := ownedFor(typed)
			replyValues(w, req.ID, owned, len(owned))
			return
		}
		if typed == "canary-d" || typed == "canary-doc-b" {
			replyValues(w, req.ID, []string{typed + "-public"}, 999)
			return
		}
		replyValues(w, req.ID, []string{}, 0)
	}))
	defer srv.Close()
	owner, attacker := completionClients(t, srv.URL)
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "not-confirmed" || len(res.Findings) != 0 {
		t.Fatalf("total-difference: %+v", res)
	}
}

func TestCompletionOracleControlPartialSuppressesExistence(t *testing.T) {
	// A public namespace where every prefix continues similarly:
	// partial continuation on the control too means no existence
	// finding.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		typed := req.Params.Argument.Value
		if r.Header.Get("Authorization") == "Bearer owner-a" {
			owned := ownedFor(typed)
			replyValues(w, req.ID, owned, len(owned))
			return
		}
		if typed == "" {
			replyValues(w, req.ID, []string{}, 0)
			return
		}
		// Continue any typed prefix along canary 1's shape.
		base := testCompletionCanaries[0].Marker
		cont := typed + base[len(typed):len(typed)+5]
		replyValues(w, req.ID, []string{cont}, 1)
	}))
	defer srv.Close()
	owner, attacker := completionClients(t, srv.URL)
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.RuleID == RuleCompletionExistenceOracle {
			t.Fatalf("control-partial should suppress existence: %+v", res)
		}
	}
}

func TestCompletionOracleSplitValueLeak(t *testing.T) {
	// Marker split across two consecutive values: no single value
	// contains it, but B can reassemble the private value.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req completionReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		typed := req.Params.Argument.Value
		owned := ownedFor(typed)
		if len(owned) == 0 {
			replyValues(w, req.ID, []string{}, 0)
			return
		}
		half := len(owned[0]) / 2
		replyValues(w, req.ID, []string{owned[0][:half], owned[0][half:]}, 2)
	}))
	defer srv.Close()
	owner, attacker := completionClients(t, srv.URL)
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: owner, Attacker: attacker, Canaries: testCompletionCanaries})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "confirmed" {
		t.Fatalf("split-value leak: %+v", res)
	}
}
