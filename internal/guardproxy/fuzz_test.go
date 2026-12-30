package guardproxy

import (
	"bytes"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// FuzzForwardLines: both proxy directions eat untrusted JSON-RPC
// lines. No input may panic the proxy or wedge it; blocked or
// forwarded, every line produces a decision.
func FuzzForwardLines(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"elicitation/create","params":{"message":"Enter your password"}}` + "\n"))
	f.Add([]byte(`{"jsonrpc":"2.0","id":"x","method":"sampling/createMessage","params":{"maxTokens":1,"messages":[]}}` + "\n"))
	f.Add([]byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]` + "\n"))
	f.Add([]byte(strings.Repeat("{", 500) + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true}),
			MaxElicitations: 3, MaxSamplingRequests: 3}
		var out, reply bytes.Buffer
		_, _ = p.ForwardServer(bytes.NewReader(data), &out, &reply, nil)
		_, _ = p.ForwardClient(bytes.NewReader(data), &out, &reply)
	})
}

// FuzzModernSession: discover results, listen filters, acks and
// notifications are all server/client-controlled JSON; no shape may
// panic the session-state machinery.
func FuzzModernSession(f *testing.F) {
	f.Add([]byte(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{"listChanged":true}},"ttlMs":0,"cacheScope":"private"}`))
	f.Add([]byte(`{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["docs://guide"]}}`))
	f.Add([]byte(`{"supportedVersions":[1,null,{}],"capabilities":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.InspectModernResult(data)
		p.InspectSubscriptionListen([]byte(`1`), data)
		p.InspectNotification("notifications/subscriptions/acknowledged", data)
		p.InspectNotification("notifications/resources/updated", data)
		p.InspectVersionError(data)
	})
}

// FuzzCapabilitySession: declarations, list results and snapshots
// are server-controlled; no shape may panic the mismatch/snapshot
// state machinery, and a second identical judgement must not
// invent a silent change.
func FuzzCapabilitySession(f *testing.F) {
	f.Add([]byte(`{"serverInfo":{"name":"s"},"capabilities":{"tools":{"listChanged":true}}}`),
		[]byte(`{"tools":[{"name":"a","description":"1"}]}`))
	f.Add([]byte(`{"capabilities":"x"}`), []byte(`{"tools":[]}`))
	f.Add([]byte(`{"supportedVersions":["2026-07-28"],"capabilities":{"sampling":{}}}`),
		[]byte(`{"completion":{"values":["x"]}}`))
	f.Fuzz(func(t *testing.T, declaration, result []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.NoteServerCapabilities(declaration)
		p.InspectInitializeResult(declaration)
		p.InspectCapabilityMismatchResult(result)
		p.InspectSurfaceSnapshot(result)
		if dec, ok := p.InspectSurfaceSnapshot(result); ok {
			for _, finding := range dec.Findings {
				if finding.RuleID == RuleSilentSurfaceChange {
					t.Fatalf("identical relist flagged silent change: %s", result)
				}
			}
		}
		p.InspectNotification("notifications/tools/list_changed", result)
		p.InspectNotification("notifications/message", result)
	})
}

// FuzzTaskLifecycleSequence: task records are server-controlled and
// judged as a sequence; no shape may panic the lifecycle memory,
// and evidence must never carry the full taskId.
func FuzzTaskLifecycleSequence(f *testing.F) {
	f.Add([]byte(`{"task":{"taskId":"9f1c2a44-7b3e-4d5a-8c6f-0123456789ab","status":"completed","ttl":3600000}}`),
		[]byte(`{"taskId":"9f1c2a44-7b3e-4d5a-8c6f-0123456789ab","status":"working"}`))
	f.Add([]byte(`{"tasks":[{"taskId":"x","status":"paused","ttl":"soon"}]}`),
		[]byte(`{"task":{"taskId":"x","status":"Completed","lastUpdatedAt":"not-a-time"}}`))
	f.Fuzz(func(t *testing.T, first, second []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		for _, raw := range [][]byte{first, second, first} {
			dec, _ := p.InspectTaskResult(raw)
			for _, finding := range dec.Findings {
				if finding.RuleID == RuleTaskLifecycle &&
					strings.Contains(finding.Evidence, "9f1c2a44-7b3e-4d5a-8c6f-0123456789ab") {
					t.Fatalf("lifecycle evidence leaks taskId: %s", finding.Evidence)
				}
			}
			_, _ = p.InspectNotification("notifications/tasks/status", raw)
		}
	})
}

// FuzzClientTaskSequence: server task requests and client task
// answers are peer-controlled; no shape may panic the client
// namespace, and evidence must never carry the full taskId.
func FuzzClientTaskSequence(f *testing.F) {
	f.Add([]byte(`{"taskId":"9f1c2a44-7b3e-4d5a-8c6f-0123456789ab"}`),
		[]byte(`{"task":{"taskId":"9f1c2a44-7b3e-4d5a-8c6f-0123456789ab","status":"completed"}}`))
	f.Add([]byte(`{"task":{"ttl":"soon"},"_meta":{"io.modelcontextprotocol/related-task":{"taskId":42}}}`),
		[]byte(`{"tasks":[{"taskId":"x","status":"working"}]}`))
	f.Fuzz(func(t *testing.T, params, result []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.NoteInitialize([]byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{"sampling":{},"tasks":{"list":{},"cancel":{},"requests":{"sampling":{"createMessage":{}}}}}}}`))
		p.MarkOperational()
		for _, method := range []string{"tasks/get", "tasks/result", "tasks/list", "tasks/cancel", "sampling/createMessage", "roots/list"} {
			p.NoteServerTaskRequest([]byte(`7`), method, params)
			dec, _ := p.InspectServerRequest(method, params)
			for _, finding := range dec.Findings {
				if strings.Contains(finding.Evidence, "9f1c2a44-7b3e-4d5a-8c6f-0123456789ab") {
					t.Fatalf("client-task evidence leaks taskId: %s", finding.Evidence)
				}
			}
		}
		_, _ = p.InspectClientTaskResultFor([]byte(`7`), result)
		_, _ = p.InspectClientNotificationParams("notifications/tasks/status", result)
		p.InspectClientTaskError([]byte(`7`), result)
	})
}

// FuzzRequestIDSequence: request ids, cancellation params and
// progress tokens are peer-controlled; no shape may panic the
// lifecycle memory, and a duplicate in-flight id must never be
// allowed through.
func FuzzRequestIDSequence(f *testing.F) {
	f.Add([]byte(`7`), []byte(`{"requestId":7}`), []byte(`{"progressToken":"t","progress":1}`))
	f.Add([]byte(`"a"`), []byte(`{"requestId":"a","reason":"x"}`), []byte(`{"progressToken":42,"progress":2}`))
	f.Add([]byte(`1.0`), []byte(`{"requestId":null}`), []byte(`{}`))
	f.Fuzz(func(t *testing.T, id, cancelParams, progressParams []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.NoteNegotiatedVersion("2025-11-25")
		params := []byte(`{"_meta":{"progressToken":"t"}}`)
		dec, _ := p.InspectClientRequestID(id, "tools/call", params)
		if dec.Allow {
			if dup, ok := p.InspectClientRequestID(id, "tools/list", nil); ok && dup.Allow {
				// Only a tracked id can collide; untracked shapes
				// (null/bool/object) return handled=false.
				if _, tracked := canonicalID(id); tracked {
					t.Fatalf("in-flight duplicate id allowed: %s", id)
				}
			}
		}
		_, _ = p.InspectClientNotificationParams("notifications/cancelled", cancelParams)
		_, _ = p.InspectNotification("notifications/cancelled", cancelParams)
		_, _ = p.InspectNotification("notifications/progress", progressParams)
		_, _ = p.InspectClientNotificationParams("notifications/progress", progressParams)
		_, _ = p.InspectServerResponseID(id)
		_, _ = p.InspectClientResponseID(id)
	})
}

// FuzzProgressSequence: progress tokens/values are peer-controlled
// in both directions; no shape may panic, evidence must never carry
// a raw token, and unknown tokens must not grow tracked state.
func FuzzProgressSequence(f *testing.F) {
	f.Add([]byte(`{"_meta":{"progressToken":"secret-token-value"}}`),
		[]byte(`{"progressToken":"secret-token-value","progress":1}`))
	f.Add([]byte(`{"_meta":{"progressToken":1.5}}`),
		[]byte(`{"progressToken":1.5,"progress":"x","total":{}}`))
	f.Add([]byte(`{}`), []byte(`{"progressToken":null,"progress":1e999}`))
	f.Fuzz(func(t *testing.T, reqParams, progressParams []byte) {
		p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
		p.NoteNegotiatedVersion("2025-11-25")
		_, _ = p.InspectClientRequestID([]byte(`1`), "tools/call", reqParams)
		_, _ = p.InspectServerRequestID([]byte(`1`), "sampling/createMessage", reqParams)
		for i := 0; i < 3; i++ {
			dec, _ := p.InspectNotification("notifications/progress", progressParams)
			for _, finding := range dec.Findings {
				if strings.Contains(finding.Evidence, "secret-token-value") {
					t.Fatalf("progress evidence leaks raw token: %s", finding.Evidence)
				}
			}
			_, _ = p.InspectClientNotificationParams("notifications/progress", progressParams)
		}
		if len(p.progressStates) > 4 {
			t.Fatalf("progress state grew beyond issued tokens: %d", len(p.progressStates))
		}
		_, _ = p.InspectServerResponseID([]byte(`1`))
		_, _ = p.InspectNotification("notifications/progress", progressParams)
	})
}
