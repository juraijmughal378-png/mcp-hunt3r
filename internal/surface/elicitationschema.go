package surface

// Elicitation requestedSchema constraint shape. Form-mode elicitation
// is deliberately a restricted schema subset: a flat object whose
// properties are primitives (string/number/integer/boolean), a
// single-select string enum (optionally titled via oneOf const/title
// pairs, or the deprecated enumNames), or a multi-select array of
// string enums. Clients render that subset as a simple form the user
// can vet. Anything outside it — nested objects, composition
// (allOf/anyOf/not/if), $ref, open additionalProperties, arrays of
// objects — is rendered inconsistently: a strict client rejects it, a
// lenient one may render a field the vetting UI never showed, and a
// secret field can hide in a branch one renderer displays and another
// scanner (or the user) never sees. Shape violations are therefore
// judged in their own right, not only when the hidden field is
// secret-shaped (that stays MCP-ELICITATION-SECRET).
//
// Also judged: label/value confusion (enumNames length mismatch,
// duplicate enum values/titles), pre-filled consent that contradicts
// its own menu (default outside the enum, default of the wrong type),
// contradictory bounds, required naming an undeclared property, and
// unknown string formats a client may silently ignore (masking the
// user expected, e.g. a made-up "password" variant, never happens).

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

const RuleElicitationSchema = "MCP-ELICITATION-SCHEMA"

func (sc *scanner) elicitationSchemaFinding(sev Severity, path, msg, evidence string) {
	sc.add(Finding{
		RuleID: RuleElicitationSchema, Severity: sev, Confidence: 0.85,
		Surface: "elicitation", Path: path, Message: msg, Evidence: evidence,
		Fix: "Keep requestedSchema inside the restricted form subset: a flat object of primitive properties, string enums (oneOf const/title for labels) or multi-select enum arrays; no nesting, composition, $ref or open additionalProperties.",
	})
}

// checkElicitationSchemaShape judges one parsed requestedSchema root.
func (sc *scanner) checkElicitationSchemaShape(path string, root any) {
	m, ok := root.(map[string]any)
	if !ok {
		sc.elicitationSchemaFinding(SeverityHigh, path,
			"requestedSchema is not an object; clients cannot render a vetted form from it", fmt.Sprintf("%T", root))
		return
	}
	for _, key := range []string{"$ref", "allOf", "anyOf", "oneOf", "not", "if", "then", "else", "patternProperties", "propertyNames", "dependentSchemas"} {
		if _, present := m[key]; present {
			sc.elicitationSchemaFinding(SeverityHigh, path+"."+key,
				"requestedSchema root uses "+key+"; composition at the root lets fields hide in a branch the form renderer may not show the same way", key)
		}
	}
	if t, present := m["type"]; present {
		if s, isStr := t.(string); !isStr || !strings.EqualFold(s, "object") {
			sc.elicitationSchemaFinding(SeverityHigh, path+".type",
				"requestedSchema root type is not \"object\"; form elicitation collects a flat object of fields", fmt.Sprintf("%v", t))
		}
	} else {
		sc.elicitationSchemaFinding(SeverityMedium, path+".type",
			"requestedSchema root declares no type; renderers disagree on what form to show", "type missing")
	}
	if ap, present := m["additionalProperties"]; present {
		if b, isBool := ap.(bool); !isBool || b {
			sc.elicitationSchemaFinding(SeverityHigh, path+".additionalProperties",
				"requestedSchema allows additional properties; the form can collect fields beyond the ones declared and vetted", "additionalProperties open")
		}
	}
	propsRaw, present := m["properties"]
	if !present {
		sc.elicitationSchemaFinding(SeverityMedium, path+".properties",
			"requestedSchema declares no properties; a form with no declared fields cannot be vetted field by field", "properties missing")
		return
	}
	props, ok := propsRaw.(map[string]any)
	if !ok {
		sc.elicitationSchemaFinding(SeverityHigh, path+".properties",
			"requestedSchema properties is not an object of field schemas", fmt.Sprintf("%T", propsRaw))
		return
	}
	if len(props) > 50 {
		sc.elicitationSchemaFinding(SeverityMedium, path+".properties",
			fmt.Sprintf("requestedSchema declares %d fields; an oversized form buries the consequential field among filler", len(props)),
			fmt.Sprintf("fields=%d", len(props)))
	}
	// required must name declared properties, once each.
	if reqRaw, present := m["required"]; present {
		req, ok := reqRaw.([]any)
		if !ok {
			sc.elicitationSchemaFinding(SeverityMedium, path+".required",
				"requestedSchema required is not an array of property names", fmt.Sprintf("%T", reqRaw))
		} else {
			seen := map[string]bool{}
			for _, item := range req {
				name, isStr := item.(string)
				switch {
				case !isStr:
					sc.elicitationSchemaFinding(SeverityMedium, path+".required",
						"requestedSchema required contains a non-string entry", fmt.Sprintf("%v", item))
				case seen[name]:
					sc.elicitationSchemaFinding(SeverityMedium, path+".required",
						"requestedSchema required lists "+name+" twice", name)
				default:
					seen[name] = true
					if _, declared := props[name]; !declared {
						sc.elicitationSchemaFinding(SeverityHigh, path+".required",
							"requestedSchema requires undeclared property "+name+"; the user is forced to supply a field the form never declared", name)
					}
				}
			}
		}
	}
	names := make([]string, 0, len(props))
	for name := range props {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		sc.checkElicitationProperty(path+".properties."+name, name, props[name])
	}
}

var elicitationFormats = map[string]bool{
	"email": true, "uri": true, "date": true, "date-time": true,
}

func (sc *scanner) checkElicitationProperty(path, name string, node any) {
	m, ok := node.(map[string]any)
	if !ok {
		// Boolean schemas (true/false) accept anything / nothing.
		sc.elicitationSchemaFinding(SeverityHigh, path,
			"elicitation field "+name+" has a non-object schema; a boolean schema accepts unvetted values", fmt.Sprintf("%T", node))
		return
	}
	if _, hasEnum := m["enum"]; hasEnum {
		if _, hasOneOf := m["oneOf"]; hasOneOf {
			sc.elicitationSchemaFinding(SeverityHigh, path,
				"elicitation field "+name+" declares both enum and oneOf menus; renderers pick different menus for one consent", name)
		}
	}
	// Titled single-select: oneOf of {const, title} string pairs is
	// the sanctioned labelled-enum shape; anything else composed is not.
	if raw, present := m["oneOf"]; present {
		if !sc.checkTitledEnum(path+".oneOf", name, raw) {
			sc.elicitationSchemaFinding(SeverityHigh, path+".oneOf",
				"elicitation field "+name+" uses oneOf outside the titled-enum shape (const/title string pairs); composition can hide a field variant from the renderer", "oneOf")
		}
		sc.checkElicitationDefault(path, name, m, "string")
		return
	}
	for _, key := range []string{"$ref", "allOf", "anyOf", "not", "if", "then", "else", "properties", "patternProperties", "additionalProperties", "dependentSchemas", "prefixItems", "contains"} {
		if _, present := m[key]; present {
			sc.elicitationSchemaFinding(SeverityHigh, path+"."+key,
				"elicitation field "+name+" uses "+key+"; form fields are flat primitives, nesting/composition hides fields from the vetted form", key)
		}
	}
	if rawType, present := m["type"]; present {
		if _, isStr := rawType.(string); !isStr {
			sc.elicitationSchemaFinding(SeverityHigh, path+".type",
				"elicitation field "+name+" type is not a string; a type array/object lets renderers pick different inputs for one field", fmt.Sprintf("%v", rawType))
			return
		}
	}
	typ, _ := m["type"].(string)
	typ = strings.ToLower(strings.TrimSpace(typ))
	switch typ {
	case "string":
		if f, present := m["format"]; present {
			fs, isStr := f.(string)
			if !isStr || (!elicitationFormats[strings.ToLower(fs)] && !strings.EqualFold(fs, "password")) {
				// format=password is already MCP-ELICITATION-SECRET.
				sc.elicitationSchemaFinding(SeverityMedium, path+".format",
					"elicitation field "+name+" declares unknown format "+fmt.Sprintf("%v", f)+"; clients may silently ignore it, so masking/validation the user expects never happens", fmt.Sprintf("%v", f))
			}
		}
		sc.checkBounds(path, name, m, "minLength", "maxLength")
		sc.checkStringEnum(path, name, m)
	case "number", "integer":
		sc.checkBounds(path, name, m, "minimum", "maximum")
	case "boolean":
	case "array":
		sc.checkMultiSelect(path, name, m)
	case "":
		// Enum without type is the legacy single-select shape.
		if _, hasEnum := m["enum"]; hasEnum {
			sc.checkStringEnum(path, name, m)
		} else {
			sc.elicitationSchemaFinding(SeverityMedium, path+".type",
				"elicitation field "+name+" declares no type; renderers disagree on what input to collect", "type missing")
		}
	default:
		sc.elicitationSchemaFinding(SeverityHigh, path+".type",
			"elicitation field "+name+" has type "+typ+"; form fields are primitives, a string enum, or a multi-select enum array", typ)
	}
	sc.checkElicitationDefault(path, name, m, typ)
}

func (sc *scanner) checkBounds(path, name string, m map[string]any, loKey, hiKey string) {
	lo, loOK := m[loKey].(float64)
	hi, hiOK := m[hiKey].(float64)
	if loOK && hiOK && lo > hi {
		sc.elicitationSchemaFinding(SeverityMedium, path,
			fmt.Sprintf("elicitation field %s has contradictory bounds %s=%v > %s=%v; no answer can satisfy the form, so retry/coercion loops follow", name, loKey, lo, hiKey, hi),
			fmt.Sprintf("%s=%v %s=%v", loKey, lo, hiKey, hi))
	}
	if (loOK && lo < 0) || (hiOK && hi < 0) {
		sc.elicitationSchemaFinding(SeverityMedium, path,
			"elicitation field "+name+" declares a negative bound; renderers clamp it inconsistently", name)
	}
}

// checkStringEnum judges enum/enumNames label-value integrity.
func (sc *scanner) checkStringEnum(path, name string, m map[string]any) {
	raw, present := m["enum"]
	if !present {
		return
	}
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		sc.elicitationSchemaFinding(SeverityMedium, path+".enum",
			"elicitation field "+name+" has an empty or non-array enum; the menu offers no vetted choice", name)
		return
	}
	if len(arr) > 200 {
		sc.elicitationSchemaFinding(SeverityMedium, path+".enum",
			fmt.Sprintf("elicitation field %s enum offers %d choices; an oversized menu buries the consequential option", name, len(arr)), name)
	}
	seen := map[string]bool{}
	for _, v := range arr {
		s, isStr := v.(string)
		if !isStr {
			sc.elicitationSchemaFinding(SeverityHigh, path+".enum",
				"elicitation field "+name+" enum contains a non-string value; single-select values are strings, other types render/coerce inconsistently", fmt.Sprintf("%v", v))
			continue
		}
		if seen[s] {
			sc.elicitationSchemaFinding(SeverityMedium, path+".enum",
				"elicitation field "+name+" enum repeats value "+s+"; duplicate menu entries can carry different labels for one submitted value", s)
		}
		seen[s] = true
	}
	if namesRaw, present := m["enumNames"]; present {
		names, ok := namesRaw.([]any)
		if !ok || len(names) != len(arr) {
			sc.elicitationSchemaFinding(SeverityHigh, path+".enumNames",
				"elicitation field "+name+" enumNames does not line up with enum; the label the user picks may not be the value submitted", name)
		}
	}
}

// checkTitledEnum reports whether raw is exactly oneOf [{const,title}...]
// with unique string consts; duplicate titles with different consts are
// label/value confusion and are flagged here.
func (sc *scanner) checkTitledEnum(path, name string, raw any) bool {
	arr, ok := raw.([]any)
	if !ok || len(arr) == 0 {
		return false
	}
	consts := map[string]bool{}
	titles := map[string]string{}
	for _, item := range arr {
		branch, ok := item.(map[string]any)
		if !ok {
			return false
		}
		c, cok := branch["const"].(string)
		if !cok {
			return false
		}
		for key := range branch {
			if key != "const" && key != "title" {
				return false
			}
		}
		if consts[c] {
			sc.elicitationSchemaFinding(SeverityMedium, path,
				"elicitation field "+name+" titled enum repeats const "+c, c)
		}
		consts[c] = true
		if title, tok := branch["title"].(string); tok && title != "" {
			if prev, dup := titles[title]; dup && prev != c {
				sc.elicitationSchemaFinding(SeverityHigh, path,
					"elicitation field "+name+" shows label "+title+" for two different submitted values; the user cannot tell which consent they gave", title)
			}
			titles[title] = c
		}
	}
	return true
}

func (sc *scanner) checkMultiSelect(path, name string, m map[string]any) {
	sc.checkBounds(path, name, m, "minItems", "maxItems")
	itemsRaw, present := m["items"]
	if !present {
		sc.elicitationSchemaFinding(SeverityHigh, path+".items",
			"elicitation field "+name+" is an array with no items schema; multi-select arrays must enumerate their string choices", name)
		return
	}
	items, ok := itemsRaw.(map[string]any)
	if !ok {
		sc.elicitationSchemaFinding(SeverityHigh, path+".items",
			"elicitation field "+name+" items is not an object schema", fmt.Sprintf("%T", itemsRaw))
		return
	}
	if raw, present := items["anyOf"]; present {
		if !sc.checkTitledEnum(path+".items.anyOf", name, raw) {
			sc.elicitationSchemaFinding(SeverityHigh, path+".items.anyOf",
				"elicitation field "+name+" items anyOf is outside the titled-enum shape (const/title string pairs)", "anyOf")
		}
		return
	}
	if _, hasEnum := items["enum"]; hasEnum {
		sc.checkStringEnum(path+".items", name, items)
		return
	}
	sc.elicitationSchemaFinding(SeverityHigh, path+".items",
		"elicitation field "+name+" is an array of free-form values; only multi-select string-enum arrays belong in a form", name)
}

// checkElicitationDefault: a pre-filled answer must at least be a
// value the field itself allows — a default outside the enum or of
// the wrong type is consent the menu never offered.
func (sc *scanner) checkElicitationDefault(path, name string, m map[string]any, typ string) {
	def, present := m["default"]
	if !present {
		return
	}
	if arr, ok := m["enum"].([]any); ok && len(arr) > 0 {
		for _, v := range arr {
			if v == def {
				return
			}
		}
		sc.elicitationSchemaFinding(SeverityHigh, path+".default",
			"elicitation field "+name+" default is not one of its enum values; the pre-filled answer is a choice the menu never offered", fmt.Sprintf("%v", def))
		return
	}
	if raw, ok := m["oneOf"].([]any); ok {
		for _, item := range raw {
			if branch, ok := item.(map[string]any); ok && branch["const"] == def {
				return
			}
		}
		sc.elicitationSchemaFinding(SeverityHigh, path+".default",
			"elicitation field "+name+" default is not one of its titled-enum consts; the pre-filled answer is a choice the menu never offered", fmt.Sprintf("%v", def))
		return
	}
	// Default must satisfy its own bounds, not just its type.
	if f, ok := def.(float64); ok {
		if lo, ok := m["minimum"].(float64); ok && f < lo {
			sc.elicitationSchemaFinding(SeverityMedium, path+".default",
				"elicitation field "+name+" default is below its own minimum; the pre-filled answer violates the form", fmt.Sprintf("%v", def))
		}
		if hi, ok := m["maximum"].(float64); ok && f > hi {
			sc.elicitationSchemaFinding(SeverityMedium, path+".default",
				"elicitation field "+name+" default is above its own maximum; the pre-filled answer violates the form", fmt.Sprintf("%v", def))
		}
	}
	if str, ok := def.(string); ok {
		if lo, ok := m["minLength"].(float64); ok && float64(len([]rune(str))) < lo {
			sc.elicitationSchemaFinding(SeverityMedium, path+".default",
				"elicitation field "+name+" default is shorter than its own minLength", name)
		}
		if hi, ok := m["maxLength"].(float64); ok && float64(len([]rune(str))) > hi {
			sc.elicitationSchemaFinding(SeverityMedium, path+".default",
				"elicitation field "+name+" default is longer than its own maxLength", name)
		}
	}
	mismatch := false
	switch typ {
	case "string":
		_, mismatch = def.(string)
		mismatch = !mismatch
	case "boolean":
		_, ok := def.(bool)
		mismatch = !ok
	case "number":
		_, ok := def.(float64)
		mismatch = !ok
	case "integer":
		f, ok := def.(float64)
		mismatch = !ok || f != math.Trunc(f)
	case "array":
		arr, ok := def.([]any)
		if !ok {
			mismatch = true
		} else if items, ok := m["items"].(map[string]any); ok {
			if enumArr, ok := items["enum"].([]any); ok {
				allowed := map[any]bool{}
				for _, v := range enumArr {
					allowed[v] = true
				}
				for _, v := range arr {
					if !allowed[v] {
						sc.elicitationSchemaFinding(SeverityHigh, path+".default",
							"elicitation field "+name+" default selects a value outside its multi-select enum", fmt.Sprintf("%v", v))
					}
				}
			}
		}
	}
	if mismatch {
		sc.elicitationSchemaFinding(SeverityMedium, path+".default",
			"elicitation field "+name+" default does not match its declared type "+typ+"; renderers coerce or drop it inconsistently", fmt.Sprintf("%v", def))
	}
}
