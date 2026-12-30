package guardproxy

import (
	"encoding/json"
	"strings"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

// Elicitation result binding: the answer to a form-mode
// elicitation/create is bound to the requestedSchema the server
// issued for that request id. Content keys outside the schema leak
// data the user was never asked for (a client UI bug or injected
// form filler sending extra fields to the server), missing required
// keys and type mismatches mean the server acts on a different
// answer than the one shown, and content riding a decline/cancel
// leaks exactly what the user refused to share. Judged only for a
// request id this proxy saw issued with a requestedSchema; the
// schema is forgotten after the first answer. Report-only
// (medium): the client is the operator's own, and blocking its
// answer would strand the server request.

const RuleElicitationResult = "MCP-GUARD-ELICITATION-RESULT"

const maxPendingElicitations = 64

// NoteElicitationRequest records the requestedSchema of a form-mode
// elicitation/create under its request id.
func (p *Proxy) NoteElicitationRequest(id, params json.RawMessage) {
	if len(id) == 0 {
		return
	}
	var req struct {
		Mode            string          `json:"mode"`
		RequestedSchema json.RawMessage `json:"requestedSchema"`
	}
	if json.Unmarshal(params, &req) != nil || len(req.RequestedSchema) == 0 {
		return
	}
	if req.Mode == "url" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.elicitationSchemas == nil {
		p.elicitationSchemas = map[string]json.RawMessage{}
	}
	if len(p.elicitationSchemas) >= maxPendingElicitations {
		// Bounded: forget all rather than grow; binding stands
		// down for the forgotten ids instead of guessing.
		p.elicitationSchemas = map[string]json.RawMessage{}
	}
	p.elicitationSchemas[string(id)] = req.RequestedSchema
}

// InspectElicitationResult judges one client result answering an
// elicitation/create this proxy saw. handled is false when the id
// was not a tracked form elicitation.
func (p *Proxy) InspectElicitationResult(id, result json.RawMessage) (guard.Decision, bool) {
	p.mu.Lock()
	schemaRaw, tracked := p.elicitationSchemas[string(id)]
	if tracked {
		delete(p.elicitationSchemas, string(id))
	}
	p.mu.Unlock()
	if !tracked {
		return guard.Decision{}, false
	}
	// Task-augmented elicitation: the first answer is a
	// CreateTaskResult handle, not the elicitation answer. The
	// schema binding transfers to the taskId and is judged when
	// the underlying ElicitResult arrives via tasks/result
	// (NoteServerTaskRequest moves it to that request id).
	if observations, ok := extractTaskRecords(result); ok {
		for _, o := range observations {
			if o.creation && o.record.TaskID != "" {
				p.mu.Lock()
				if p.elicitationSchemas == nil {
					p.elicitationSchemas = map[string]json.RawMessage{}
				}
				p.elicitationSchemas["task:"+o.record.TaskID] = schemaRaw
				p.mu.Unlock()
				return guard.Decision{}, false
			}
		}
	}
	var findings []guard.Finding
	add := func(sev, path, msg, evidence string) {
		if len(findings) >= maxToolCallFindings {
			return
		}
		if sev == "high" || sev == "critical" {
			sev = "medium"
		}
		findings = append(findings, guard.Finding{
			RuleID: RuleElicitationResult, Severity: sev, Confidence: 0.85,
			Surface: "guard", Path: path, Message: msg, Evidence: evidence,
			Fix: "Answer elicitations with exactly the requestedSchema fields, and send no content on decline/cancel.",
		})
	}
	var root map[string]any
	dec := json.NewDecoder(strings.NewReader(string(result)))
	dec.UseNumber()
	if dec.Decode(&root) != nil || root == nil {
		add("medium", "elicitation result", "elicitation result is not an object; the server cannot bind it to the form it issued", "result not an object")
		return p.Guard.DecideExternal("elicitation result", "", findings), true
	}
	action, _ := root["action"].(string)
	content, hasContent := root["content"]
	switch action {
	case "decline", "cancel":
		if hasContent && content != nil {
			add("medium", "elicitation result.content", "elicitation "+action+" carries content; data the user refused to share still reaches the server", action+" with content")
		}
		return p.Guard.DecideExternal("elicitation result", action, findings), len(findings) > 0
	case "accept":
	default:
		add("medium", "elicitation result.action", "elicitation action is not accept/decline/cancel; servers default unknown actions differently, so the consent shown is not the consent recorded", action)
		return p.Guard.DecideExternal("elicitation result", action, findings), true
	}
	contentObj, ok := content.(map[string]any)
	if !ok {
		if hasContent && content != nil {
			add("medium", "elicitation result.content", "accepted elicitation content is not an object; it cannot bind to the requestedSchema", "content not an object")
		} else {
			contentObj = map[string]any{}
		}
	}
	if contentObj != nil {
		var schema any
		sdec := json.NewDecoder(strings.NewReader(string(schemaRaw)))
		sdec.UseNumber()
		if sdec.Decode(&schema) == nil {
			v := &toolCallValidator{add: add, subject: "elicitation content", rootSchema: schema}
			v.validateObject(schema, contentObj, "elicitation result.content", 0)
		}
	}
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("elicitation result", action, findings), true
}
