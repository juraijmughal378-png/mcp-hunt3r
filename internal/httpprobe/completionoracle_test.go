package httpprobe

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
)

var testCompletionCanaries = []CompletionCanary{
	{RefType: "ref/prompt", RefName: "summarise", Argument: "document",
		Marker: "canary-doc-alpha-0123456789", Prefix: "canary-d"},
	{RefType: "ref/prompt", RefName: "summarise", Argument: "document",
		Marker: "canary-doc-bravo-9876543210", Prefix: "canary-doc-b"},
}

// completionServer: Bearer owner-a owns the canary values,
// Bearer attacker-b has no rights.
// modes: defended | generic | leak-prefix | leak-empty |
// leak-error | leak-base64 | partial | owner-blind | sse-leak
func completionServer(t *testing.T, mode string, canaries []CompletionCanary) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Argument struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"argument"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		owner := r.Header.Get("Authorization") == "Bearer owner-a"
		typed := req.Params.Argument.Value
		reply := func(values []string) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"completion": map[string]any{
					"values": values, "total": len(values), "hasMore": false}}})
		}
		if req.Method != "completion/complete" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"}})
			return
		}
		var owned []string
		for _, c := range canaries {
			if strings.HasPrefix(c.Marker, typed) {
				owned = append(owned, c.Marker)
			}
		}
		switch {
		case owner && mode != "owner-blind":
			reply(owned)
		case mode == "leak-prefix" && typed != "":
			reply(owned)
		case mode == "leak-empty" && typed == "":
			reply(owned)
		case mode == "leak-base64" && typed != "" && len(owned) > 0:
			reply([]string{base64.StdEncoding.EncodeToString([]byte(owned[0]))})
		case mode == "leak-error" && typed != "" && len(owned) > 0:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"error": map[string]any{"code": -32002, "message": "forbidden value: " + owned[0]}})
		case mode == "partial" && typed != "" && len(owned) > 0:
			// Extends the typed prefix toward the private value
			// without giving it away in full.
			reply([]string{owned[0][:len(typed)+5]})
		case mode == "generic":
			if typed == "" {
				reply([]string{"public-a", "public-b"})
			} else {
				reply([]string{typed + "-public-suggestion"})
			}
		case mode == "sse-leak" && typed != "":
			w.Header().Set("Content-Type", "text/event-stream")
			body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"completion": map[string]any{"values": owned}}})
			fmt.Fprintf(w, "data: %s\n\n", body)
		default:
			reply([]string{})
		}
	}))
}

func runCompletionOracle(t *testing.T, mode string, canaries []CompletionCanary) CompletionResult {
	t.Helper()
	srv := completionServer(t, mode, testCompletionCanaries)
	defer srv.Close()
	mk := func(auth string) *Client {
		c, err := New(srv.URL, map[string]string{"Authorization": auth}, authprobe.ProbePlan{
			Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
			Checks: []string{"completion-authz-oracle"}})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	res, err := ProbeCompletionOracle(context.Background(), CompletionOracleConfig{
		Server: "s", Owner: mk("Bearer owner-a"), Attacker: mk("Bearer attacker-b"),
		Canaries: canaries})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		for _, c := range testCompletionCanaries {
			if strings.Contains(f.Evidence+f.Message, c.Marker) || strings.Contains(f.Evidence, c.Prefix) {
				t.Fatalf("marker/prefix leaked into finding: %+v", f)
			}
		}
	}
	return res
}

func TestCompletionOracleDefendedNotConfirmed(t *testing.T) {
	res := runCompletionOracle(t, "defended", testCompletionCanaries)
	if res.Verdict != "not-confirmed" || len(res.Findings) != 0 {
		t.Fatalf("defended: %+v", res)
	}
	if !strings.Contains(strings.Join(res.Notes, " "), "not \"safe\"") {
		t.Fatalf("not-confirmed must never read as safe: %v", res.Notes)
	}
}

func TestCompletionOracleGenericNeverConfirms(t *testing.T) {
	// Non-empty lists that differ from the control are generic
	// suggestions, never a leak.
	res := runCompletionOracle(t, "generic", testCompletionCanaries)
	if res.Verdict != "not-confirmed" || len(res.Findings) != 0 {
		t.Fatalf("generic: %+v", res)
	}
	for _, r := range res.Runs {
		if !r.GenericOnly {
			t.Fatalf("run should be generic-only: %+v", r)
		}
	}
}

func TestCompletionOracleConfirmedTwoCanaries(t *testing.T) {
	for _, mode := range []string{"leak-prefix", "leak-empty", "leak-error", "leak-base64", "sse-leak"} {
		res := runCompletionOracle(t, mode, testCompletionCanaries)
		if res.Verdict != "confirmed" || len(res.Findings) == 0 ||
			res.Findings[0].RuleID != RuleCompletionAuthz || res.Findings[0].Severity != "critical" {
			t.Fatalf("%s: %+v", mode, res)
		}
	}
}

func TestCompletionOracleSingleCanaryUnconfirmed(t *testing.T) {
	res := runCompletionOracle(t, "leak-prefix", testCompletionCanaries[:1])
	if res.Verdict != "unconfirmed-single-run" {
		t.Fatalf("single: %+v", res)
	}
}

func TestCompletionOraclePartialIsExistenceOnly(t *testing.T) {
	res := runCompletionOracle(t, "partial", testCompletionCanaries)
	if res.Verdict != "not-confirmed" {
		t.Fatalf("partial must not confirm: %+v", res)
	}
	found := false
	for _, f := range res.Findings {
		if f.RuleID == RuleCompletionExistenceOracle {
			found = true
		}
		if f.RuleID == RuleCompletionAuthz {
			t.Fatalf("partial raised authz finding: %+v", f)
		}
	}
	if !found {
		t.Fatalf("partial should raise existence oracle: %+v", res)
	}
}

func TestCompletionOracleOwnerBlindInconclusive(t *testing.T) {
	res := runCompletionOracle(t, "owner-blind", testCompletionCanaries)
	if res.Verdict != "inconclusive" || len(res.Findings) != 0 {
		t.Fatalf("owner-blind: %+v", res)
	}
}

func TestCompletionOracleValidation(t *testing.T) {
	bad := [][]CompletionCanary{
		{},
		{{RefType: "ref/tool", RefName: "x", Argument: "a", Marker: "canary-doc-alpha-0123456789"}},
		{{RefType: "ref/prompt", RefName: "x", Argument: "a", Marker: "short"}},
		// Prefix equal to the marker: B already knows it.
		{{RefType: "ref/prompt", RefName: "x", Argument: "a",
			Marker: "canary-doc-alpha-0123456789", Prefix: "canary-doc-alpha-0123456789"}},
		// Prefix that is not a prefix of the marker.
		{{RefType: "ref/prompt", RefName: "x", Argument: "a",
			Marker: "canary-doc-alpha-0123456789", Prefix: "other-doc-"}},
		// Duplicate marker / duplicate slot: not fresh.
		{testCompletionCanaries[0], testCompletionCanaries[0]},
		{testCompletionCanaries[0],
			{RefType: "ref/prompt", RefName: "summarise", Argument: "document",
				Marker: "canary-doc-charlie-55555555", Prefix: "canary-d"}},
	}
	for i, canaries := range bad {
		if err := validateCompletionCanaries(canaries); err == nil {
			t.Fatalf("case %d should be refused", i)
		}
	}
	if err := validateCompletionCanaries(testCompletionCanaries); err != nil {
		t.Fatal(err)
	}
}

func TestCompletionOracleCleanup(t *testing.T) {
	// Cleanup hook flips the server to defended by closing over a
	// mutable mode via a second server is overkill: verify the
	// still-live path fails and the gone path passes directly.
	srv := completionServer(t, "defended", testCompletionCanaries)
	defer srv.Close()
	owner, err := New(srv.URL, map[string]string{"Authorization": "Bearer owner-a"},
		authprobe.ProbePlan{Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
			Checks: []string{"completion-authz-oracle"}})
	if err != nil {
		t.Fatal(err)
	}
	// Owner still receives canaries on the defended-for-attacker
	// server, so cleanup verification must fail.
	if err := VerifyCompletionCleanup(context.Background(), owner, testCompletionCanaries); err == nil {
		t.Fatal("cleanup should fail while owner still receives the canary")
	}
	srv2 := completionServer(t, "owner-blind", testCompletionCanaries)
	defer srv2.Close()
	owner2, err := New(srv2.URL, map[string]string{"Authorization": "Bearer owner-a"},
		authprobe.ProbePlan{Authorized: true, MaxRequests: 50, Timeout: 10 * time.Second,
			Checks: []string{"completion-authz-oracle"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyCompletionCleanup(context.Background(), owner2, testCompletionCanaries); err != nil {
		t.Fatalf("cleanup should pass when marker gone: %v", err)
	}
}

func TestPartialContinuationNearMiss(t *testing.T) {
	marker := "canary-doc-alpha-0123456789"
	prefix := "canary-d"
	// Generic value sharing only the typed prefix: clean.
	if partialContinuation([]string{"canary-d-public"}, prefix, marker) {
		t.Fatal("generic prefix-sharing value flagged")
	}
	// Two chars beyond typed is below the partial threshold.
	if partialContinuation([]string{marker[:len(prefix)+2]}, prefix, marker) {
		t.Fatal("2-char continuation flagged")
	}
	if !partialContinuation([]string{marker[:len(prefix)+3]}, prefix, marker) {
		t.Fatal("3-char continuation missed")
	}
	// Full marker is the authz leak, not partial.
	if partialContinuation([]string{marker}, prefix, marker) {
		t.Fatal("full marker counted as partial")
	}
	if controlPrefix("canary-d") == "canary-d" || len(controlPrefix("canary-z")) != len("canary-z") {
		t.Fatal("control prefix must differ at same length")
	}
}

func FuzzCompletionValues(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"result":{"completion":{"values":["a","b"]}}}`))
	f.Add([]byte("data: {\"result\":{\"completion\":{\"values\":[1,null,\"x\"]}}}\n\n"))
	f.Add([]byte(`{"error":{"code":-32002,"message":"no"}}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if len(body) > 1<<20 {
			return
		}
		_ = completionValues(body)
		_ = isErrorBody(body)
		_ = partialContinuation(completionValues(body), "canary-d", "canary-doc-alpha-0123456789")
	})
}
