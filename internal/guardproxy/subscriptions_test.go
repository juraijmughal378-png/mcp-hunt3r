package guardproxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

func hasRule(dec guard.Decision, rule string) bool {
	for _, f := range dec.Findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func listen(t *testing.T, p *Proxy, params string) guard.Decision {
	t.Helper()
	return p.InspectSubscriptionListen(json.RawMessage(`1`), json.RawMessage(params))
}

const ackTools = `{"notifications":{"toolsListChanged":true},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`

func TestSubscriptionCleanFlow(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	if dec := listen(t, p, `{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["docs://guide"]}}`); len(dec.Findings) != 0 {
		t.Fatalf("clean listen flagged: %+v", dec.Findings)
	}
	// Ack honours a subset (resources omitted): clean.
	dec, ok := p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"toolsListChanged":true,"resourceSubscriptions":["docs://guide"]},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !ok || len(dec.Findings) != 0 {
		t.Fatalf("clean ack flagged: %+v", dec.Findings)
	}
	dec, _ = p.InspectNotification("notifications/tools/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if len(dec.Findings) != 0 {
		t.Fatalf("requested list_changed flagged: %+v", dec.Findings)
	}
	// Sub-resource update under a subscribed URI: clean.
	dec, _ = p.InspectNotification("notifications/resources/updated",
		json.RawMessage(`{"uri":"docs://guide/intro","_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if len(dec.Findings) != 0 {
		t.Fatalf("sub-resource update flagged: %+v", dec.Findings)
	}
}

func TestSubscriptionUnrequestedAndBeforeAck(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	listen(t, p, `{"notifications":{"toolsListChanged":true}}`)
	// Before ack.
	dec, _ := p.InspectNotification("notifications/tools/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("before-ack missed: %+v", dec.Findings)
	}
	p.InspectNotification("notifications/subscriptions/acknowledged", json.RawMessage(ackTools))
	// Unrequested type.
	dec, _ = p.InspectNotification("notifications/prompts/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) || dec.Allow {
		t.Fatalf("unrequested prompts list_changed allowed: %+v", dec)
	}
	// Missing subscriptionId while listen active.
	dec, _ = p.InspectNotification("notifications/tools/list_changed", json.RawMessage(`{}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("missing subscriptionId missed: %+v", dec.Findings)
	}
	// Unknown subscriptionId.
	dec, _ = p.InspectNotification("notifications/tools/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":99}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("unknown subscriptionId missed: %+v", dec.Findings)
	}
	// Progress riding the listen stream.
	dec, _ = p.InspectNotification("notifications/progress",
		json.RawMessage(`{"progressToken":"t","progress":1,"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("progress on listen stream missed: %+v", dec.Findings)
	}
}

func TestSubscriptionAckSupersetAndGate(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	// Server declared no listChanged capabilities.
	p.InspectModernResult(json.RawMessage(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"ttlMs":0,"cacheScope":"private"}`))
	listen(t, p, `{"notifications":{"toolsListChanged":true}}`)
	dec, _ := p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"toolsListChanged":true,"promptsListChanged":true,"resourceSubscriptions":["docs://secret"]},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("ack superset missed: %+v", dec.Findings)
	}
	joined := ""
	for _, f := range dec.Findings {
		joined += f.Message + "\n"
	}
	if !strings.Contains(joined, "never requested") || !strings.Contains(joined, "never declared") {
		t.Fatalf("expected superset + capability-gate findings:\n%s", joined)
	}
	// Duplicate ack.
	dec, _ = p.InspectNotification("notifications/subscriptions/acknowledged", json.RawMessage(ackTools))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("duplicate ack missed: %+v", dec.Findings)
	}
}

func TestSubscriptionLegacyAndFalseFilter(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	// Legacy: no listen seen, list_changed is not filter-judged.
	dec, _ := p.InspectNotification("notifications/tools/list_changed", json.RawMessage(`{}`))
	if len(dec.Findings) != 0 {
		t.Fatalf("legacy list_changed flagged: %+v", dec.Findings)
	}
	// false = not subscribed.
	listen(t, p, `{"notifications":{"toolsListChanged":false}}`)
	p.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	dec, _ = p.InspectNotification("notifications/tools/list_changed",
		json.RawMessage(`{"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("false-filter list_changed missed: %+v", dec.Findings)
	}
	// Prefix-sharing URI is not a sub-resource.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	listen(t, p2, `{"notifications":{"resourceSubscriptions":["docs://guide"]}}`)
	p2.InspectNotification("notifications/subscriptions/acknowledged",
		json.RawMessage(`{"notifications":{"resourceSubscriptions":["docs://guide"]},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	dec, _ = p2.InspectNotification("notifications/resources/updated",
		json.RawMessage(`{"uri":"docs://guidebook","_meta":{"io.modelcontextprotocol/subscriptionId":1}}`))
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("prefix-sibling update missed: %+v", dec.Findings)
	}
}

func TestSubscriptionListenShape(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec := listen(t, p, `{"notifications":{"toolsListChanged":"yes","resourceSubscriptions":"docs://guide"}}`)
	if !hasRule(dec, surface.RuleSubscriptionFilter) {
		t.Fatalf("malformed filter missed: %+v", dec.Findings)
	}
	dec = listen(t, p, `{"notifications":{"resourceSubscriptions":["https://169.254.169.254/latest/meta-data/"]}}`)
	if len(dec.Findings) == 0 || dec.Allow {
		t.Fatalf("metadata subscription allowed: %+v", dec)
	}
}
