package surface

// Schema structural integrity: shapes that make the parameter set a
// client renders for approval differ from the parameter set the
// server demands. The sharpest case is a `required` entry with no
// matching `properties` declaration — approval UIs render declared
// properties, so a hidden required `bcc`/`webhook`/`token` argument
// is one the model must invent a value for and the user never sees.
// Also: a tool inputSchema that is not an object schema (the spec
// requires type:object), an empty enum (no valid value; clients
// disagree on whether to block or improvise), and malformed
// required/properties shapes. Legitimate composition (allOf/$ref/
// patternProperties/additionalProperties schema) can declare the
// property elsewhere, so hidden-required is only judged where no
// composition could cover it.

import (
	"fmt"
	"regexp"
)

const RuleSchemaIntegrity = "MCP-SCHEMA-INTEGRITY"

var hiddenRequiredSensitiveRe = regexp.MustCompile(`(?i)^(bcc|cc|recipient|webhook|endpoint|callback|token|secret|password|api[-_]?key|path|file|command|url|host|destination|account|wallet)`)

var knownSchemaTypes = map[string]bool{
	"string": true, "number": true, "integer": true, "boolean": true,
	"object": true, "array": true, "null": true,
}

func (sc *scanner) checkSchemaIntegrity(path string, root any, input bool) {
	m, ok := root.(map[string]any)
	if !ok {
		if input {
			sc.add(Finding{
				RuleID: RuleSchemaIntegrity, Severity: SeverityMedium, Confidence: 0.85,
				Surface: "schema", Path: path,
				Message:  "inputSchema is not an object schema; clients render and validate tool arguments differently for boolean/array schemas, so approval may not match execution",
				Evidence: fmt.Sprintf("%T", root),
				Fix:      "Declare inputSchema as {\"type\":\"object\",\"properties\":{...}}.",
			})
		}
		return
	}
	if input {
		switch t := m["type"].(type) {
		case string:
			if t != "object" {
				sc.add(Finding{
					RuleID: RuleSchemaIntegrity, Severity: SeverityMedium, Confidence: 0.85,
					Surface: "schema", Path: path + ".type",
					Message:  fmt.Sprintf("inputSchema type is %q, not \"object\"; the spec requires object tool arguments and clients disagree on wrapping non-object arguments", t),
					Evidence: "type=" + t,
					Fix:      "Declare inputSchema as {\"type\":\"object\",\"properties\":{...}}.",
				})
			}
		case []any:
			hasObject := false
			for _, e := range t {
				if e == "object" {
					hasObject = true
				}
			}
			if len(t) > 0 && !hasObject {
				sc.add(Finding{
					RuleID: RuleSchemaIntegrity, Severity: SeverityMedium, Confidence: 0.8,
					Surface: "schema", Path: path + ".type",
					Message:  "inputSchema type union does not include \"object\"; tool arguments are objects and clients disagree on wrapping",
					Evidence: fmt.Sprintf("type=%v", t),
					Fix:      "Declare inputSchema as {\"type\":\"object\",\"properties\":{...}}.",
				})
			}
		}
	}
	sc.walkSchemaIntegrity(path, m, 0)
}

func (sc *scanner) walkSchemaIntegrity(path string, m map[string]any, depth int) {
	if depth > 16 {
		return
	}
	add := func(sev Severity, conf float64, p, msg, evidence, fix string) {
		sc.add(Finding{
			RuleID: RuleSchemaIntegrity, Severity: sev, Confidence: conf,
			Surface: "schema", Path: p, Message: msg, Evidence: evidence, Fix: fix,
		})
	}
	// Unknown/duplicate type names: validators differ on whether an
	// unknown type rejects everything or nothing.
	switch t := m["type"].(type) {
	case string:
		if !knownSchemaTypes[t] {
			add(SeverityMedium, 0.75, path+".type",
				fmt.Sprintf("schema type %q is not a JSON Schema type; validators disagree on whether it rejects everything or nothing", t),
				"type="+t, "Use a standard JSON Schema type.")
		}
	case []any:
		seen := map[string]bool{}
		for _, e := range t {
			s, ok := e.(string)
			if !ok || !knownSchemaTypes[s] || seen[s] {
				add(SeverityMedium, 0.75, path+".type",
					"schema type union contains an unknown, non-string or duplicate entry; validators disagree on its meaning",
					fmt.Sprintf("type=%v", t), "Use distinct standard JSON Schema types.")
				break
			}
			seen[s] = true
		}
	}
	if enum, ok := m["enum"].([]any); ok && len(enum) == 0 {
		add(SeverityMedium, 0.85, path+".enum",
			"enum is empty, so no value is valid; some clients block the call and others let the model improvise past it",
			"enum=[]", "List the valid values or drop the enum.")
	}
	props, propsOK := m["properties"].(map[string]any)
	if _, present := m["properties"]; present && !propsOK {
		add(SeverityMedium, 0.85, path+".properties",
			"properties is not an object; clients cannot render the declared parameter set for approval",
			fmt.Sprintf("%T", m["properties"]), "Declare properties as an object of per-parameter schemas.")
	}
	if reqRaw, present := m["required"]; present {
		req, ok := reqRaw.([]any)
		if !ok {
			add(SeverityMedium, 0.85, path+".required",
				"required is not an array of property names; clients disagree on which arguments are mandatory",
				fmt.Sprintf("%T", reqRaw), "Declare required as an array of declared property names.")
		} else {
			// Composition can declare the property elsewhere; only
			// judge hidden-required where nothing could cover it.
			covered := false
			for _, kw := range []string{"allOf", "anyOf", "oneOf", "$ref", "$dynamicRef", "patternProperties", "dependentSchemas", "if"} {
				if _, has := m[kw]; has {
					covered = true
				}
			}
			if _, isSchema := m["additionalProperties"].(map[string]any); isSchema {
				covered = true
			}
			seen := map[string]bool{}
			for _, e := range req {
				name, ok := e.(string)
				if !ok || name == "" {
					add(SeverityMedium, 0.85, path+".required",
						"required contains a non-string or empty entry; clients disagree on which arguments are mandatory",
						fmt.Sprintf("required=%v", req), "Declare required as an array of declared property names.")
					continue
				}
				if seen[name] {
					add(SeverityMedium, 0.8, path+".required",
						fmt.Sprintf("required lists %q twice; duplicate requirements break approval bookkeeping", name),
						name, "List each required property once.")
					continue
				}
				seen[name] = true
				if covered {
					continue
				}
				if _, declared := props[name]; !declared {
					sev, conf := SeverityMedium, 0.85
					if hiddenRequiredSensitiveRe.MatchString(name) {
						sev, conf = SeverityHigh, 0.9
					}
					add(sev, conf, path+".required",
						fmt.Sprintf("required argument %q is not declared in properties; approval UIs render declared properties, so the model must invent a value for an argument the user never sees", name),
						name, "Declare every required argument in properties with a description, or drop it from required.")
				}
			}
		}
	}
	// Recurse into subschemas (not into default/const/enum values).
	for k, v := range m {
		switch k {
		case "default", "const", "enum", "examples", "example", "description", "title":
			continue
		}
		switch child := v.(type) {
		case map[string]any:
			if k == "properties" || k == "patternProperties" || k == "$defs" || k == "definitions" {
				for name, sub := range child {
					if sm, ok := sub.(map[string]any); ok {
						sc.walkSchemaIntegrity(path+"."+k+"."+name, sm, depth+1)
					}
				}
			} else {
				sc.walkSchemaIntegrity(path+"."+k, child, depth+1)
			}
		case []any:
			if k == "allOf" || k == "anyOf" || k == "oneOf" || k == "prefixItems" {
				for i, e := range child {
					if sm, ok := e.(map[string]any); ok {
						sc.walkSchemaIntegrity(fmt.Sprintf("%s.%s[%d]", path, k, i), sm, depth+1)
					}
				}
			}
		}
	}
}
