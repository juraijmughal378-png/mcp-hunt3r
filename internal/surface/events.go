package surface

// Events extension (SEP-3415) event-type declarations from
// events/list: name/title/description reach the model/user, and
// input/payload schemas shape what subscribers send and receive.
// Declaring webhook delivery is not itself a finding (the guard
// judges actual subscriptions); unknown delivery modes and
// duplicate event names are.

import (
	"encoding/json"
	"fmt"
)

const RuleEventDeclaration = "MCP-EVENT-DECLARATION"

// EventType is one events/list entry.
type EventType struct {
	Name          string          `json:"name"`
	Title         string          `json:"title,omitempty"`
	Description   string          `json:"description,omitempty"`
	InputSchema   json.RawMessage `json:"inputSchema,omitempty"`
	PayloadSchema json.RawMessage `json:"payloadSchema,omitempty"`
	Delivery      []string        `json:"delivery,omitempty"`
	Meta          map[string]any  `json:"_meta,omitempty"`
}

func (sc *scanner) scanEventTypes(events []EventType) {
	events = capItems(events, sc.opts.MaxItems, "event types", sc)
	seen := map[string]int{}
	for i, ev := range events {
		sc.coverage.EventsScanned++
		base := fmt.Sprintf("events[%d:%s]", i, ev.Name)
		sc.scanText("event", base+".name", ev.Name, modeInstruction)
		sc.scanText("event", base+".title", ev.Title, modeInstruction)
		sc.scanText("event", base+".description", ev.Description, modeInstruction)
		sc.scanSchema(base+".inputSchema", ev.InputSchema, true)
		sc.scanSchema(base+".payloadSchema", ev.PayloadSchema, false)
		sc.scanMeta(base, ev.Meta, nil)
		if ev.Name == "" {
			sc.add(Finding{
				RuleID: RuleEventDeclaration, Severity: SeverityMedium, Confidence: 0.85,
				Surface: "event", Path: base + ".name",
				Message: "event type has an empty name; subscriptions cannot bind to it unambiguously",
				Fix:     "Give every event type a stable unique name.",
			})
		} else if j, dup := seen[ev.Name]; dup {
			sc.add(Finding{
				RuleID: RuleDuplicateEntry, Severity: SeverityHigh, Confidence: 0.9,
				Surface: "event", Path: base + ".name",
				Message:  fmt.Sprintf("event name %q is listed twice (events[%d] and events[%d]); which payload schema applies is client-dependent", ev.Name, j, i),
				Evidence: ev.Name,
				Fix:      "List each event name exactly once.",
			})
		} else {
			seen[ev.Name] = i
		}
		for _, mode := range ev.Delivery {
			switch mode {
			case "poll", "push", "webhook":
			default:
				sc.add(Finding{
					RuleID: RuleEventDeclaration, Severity: SeverityMedium, Confidence: 0.85,
					Surface: "event", Path: base + ".delivery",
					Message:  "event type declares unknown delivery mode " + mode + "; clients may fall back to a delivery path the operator did not review",
					Evidence: mode,
					Fix:      "Declare only poll, push or webhook delivery.",
				})
			}
		}
	}
}
