package guardproxy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
)

func completionProxy() *Proxy {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(`{"prompts":[{"name":"greet","arguments":[{"name":"who"},{"name":"lang"}]},{"name":"ping"}]}`))
	p.NoteServerResult(json.RawMessage(`{"resourceTemplates":[{"uriTemplate":"db://schema/{table}","name":"table"},{"uriTemplate":"docs://pages/{+path}{?q,lang}","name":"page"}]}`))
	p.NoteServerResult(json.RawMessage(`{"resources":[{"uri":"db://schema/users","name":"users"}]}`))
	return p
}

func TestCompletionRefBinding(t *testing.T) {
	p := completionProxy()
	clean := []string{
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"al"},"context":{"arguments":{"lang":"en"}}}`,
		`{"ref":{"type":"ref/prompt","name":"greet","title":"Greeting"},"argument":{"name":"lang","value":""}}`,
		`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"table","value":"us"}}`,
		`{"ref":{"type":"ref/resource","uri":"docs://pages/{+path}{?q,lang}"},"argument":{"name":"lang","value":"e"},"context":{"arguments":{"path":"intro","q":"x"}}}`,
		`{"ref":{"type":"ref/resource","uri":"db://schema/users"},"argument":{"name":"table","value":"us"}}`,
	}
	for _, c := range clean {
		if dec := p.InspectCompletionRequest(json.RawMessage(c)); len(dec.Findings) > 0 {
			t.Errorf("clean completion flagged: %s -> %+v", c, dec.Findings)
		}
	}
	blocked := []string{
		// Unadvertised prompt / template: enumeration of hidden surface.
		`{"ref":{"type":"ref/prompt","name":"admin_dump"},"argument":{"name":"who","value":""}}`,
		`{"ref":{"type":"ref/resource","uri":"db://admin/{table}"},"argument":{"name":"table","value":""}}`,
		`{"ref":{"type":"ref/resource","uri":"http://169.254.169.254/{x}"},"argument":{"name":"x","value":""}}`,
	}
	for _, c := range blocked {
		dec := p.InspectCompletionRequest(json.RawMessage(c))
		if dec.Allow {
			t.Errorf("hidden-surface completion allowed: %s -> %+v", c, dec.Findings)
		}
	}
	reported := []string{
		`{"argument":{"name":"who","value":"a"}}`,                                                                                      // no ref
		`{"ref":{"type":"ref/tool","name":"greet"},"argument":{"name":"who","value":"a"}}`,                                             // unknown ref type
		`{"ref":{"type":"ref/prompt"},"argument":{"name":"who","value":"a"}}`,                                                          // no name
		`{"ref":{"type":"ref/resource"},"argument":{"name":"table","value":"a"}}`,                                                      // no uri
		`{"ref":{"type":"ref/prompt","name":"greet","uri":"db://x"},"argument":{"name":"who","value":"a"}}`,                            // name+uri
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"secret","value":"a"}}`,                                        // undeclared argument
		`{"ref":{"type":"ref/prompt","name":"ping"},"argument":{"name":"who","value":"a"}}`,                                            // prompt declares no arguments
		`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"column","value":"a"}}`,                         // not a template var
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"a"},"context":{"arguments":{"tenant":"acme"}}}`, // undeclared context
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":42}}`,                                            // non-string value
		`{"ref":{"type":"ref/prompt","name":"greet"}}`,                                                                                 // no argument
		`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"table","value":"../../etc/"}}`,                 // traversal prefix
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"a"},"context":{"arguments":{"lang":7}}}`,        // non-string context
		`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"` + strings.Repeat("a", 5000) + `"}}`,           // oversized prefix
	}
	for _, c := range reported {
		if dec := p.InspectCompletionRequest(json.RawMessage(c)); !hasRule(dec, RuleCompletionRef) {
			t.Errorf("malformed/unbound completion not reported: %.80s -> %+v", c, dec.Findings)
		}
	}
}

func TestCompletionRefNoInventory(t *testing.T) {
	// Before any listing, binding cannot be judged: a well-shaped
	// request stays clean, shape violations still report.
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	dec := p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/prompt","name":"anything"},"argument":{"name":"x","value":""}}`))
	if len(dec.Findings) > 0 {
		t.Fatalf("no-inventory completion flagged: %+v", dec.Findings)
	}
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"file:///home/alice/.ssh/{f}"},"argument":{"name":"f","value":""}}`))
	if dec.Allow {
		t.Fatalf("credential-template completion allowed: %+v", dec.Findings)
	}
}

func TestTemplateVarNames(t *testing.T) {
	got := templateVarNames("docs://pages/{+path}{?q,lang}{#frag}{id:3}{tags*}")
	want := []string{"path", "q", "lang", "frag", "id", "tags"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("templateVarNames = %v, want %v", got, want)
	}
}

func TestCompletionForwardClientBlocked(t *testing.T) {
	p := completionProxy()
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"completion/complete\",\"params\":{\"ref\":{\"type\":\"ref/prompt\",\"name\":\"hidden\"},\"argument\":{\"name\":\"x\",\"value\":\"\"}}}\n" +
		"{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"completion/complete\",\"params\":{\"ref\":{\"type\":\"ref/prompt\",\"name\":\"greet\"},\"argument\":{\"name\":\"who\",\"value\":\"al\"}}}\n")
	var out, reply strings.Builder
	blocked, err := p.ForwardClient(in, &out, &reply)
	if err != nil || blocked != 1 {
		t.Fatalf("blocked=%d err=%v", blocked, err)
	}
	if strings.Contains(out.String(), "hidden") || !strings.Contains(out.String(), "greet") {
		t.Fatalf("forwarding wrong: out=%q reply=%q", out.String(), reply.String())
	}
}

func TestCompletionRefAdversarial(t *testing.T) {
	p := completionProxy()
	// Malformed refs block (crash class), not just report.
	for _, c := range []string{
		`{"argument":{"name":"who","value":"a"}}`,
		`{"ref":{"type":"Ref/Prompt","name":"greet"},"argument":{"name":"who","value":"a"}}`,
		`{"ref":{"type":"ref/prompt"},"argument":{"name":"who","value":"a"}}`,
		`{"ref":{"type":"ref/prompt","name":"greet "},"argument":{"name":"who","value":"a"}}`,
		`{"ref":{"type":"ref/resource","uri":"db://schema/%7Btable%7D"},"argument":{"name":"table","value":""}}`,
		`{"ref":{"type":"ref/resource","uri":"db://schema/{table}#frag"},"argument":{"name":"table","value":""}}`,
	} {
		if dec := p.InspectCompletionRequest(json.RawMessage(c)); dec.Allow {
			t.Errorf("adversarial completion allowed: %s -> %+v", c, dec.Findings)
		}
	}
	// Encoded traversal and slash below a simple var report; slash
	// under a reserved var is legitimate.
	dec := p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"table","value":"%2e%2e/admin"}}`))
	if !hasRule(dec, RuleCompletionRef) {
		t.Fatalf("encoded traversal missed: %+v", dec.Findings)
	}
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"table","value":"admin/secrets"}}`))
	if !hasRule(dec, RuleCompletionRef) {
		t.Fatalf("slash prefix missed: %+v", dec.Findings)
	}
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"docs://pages/{+path}{?q,lang}"},"argument":{"name":"path","value":"guide/intro"}}`))
	if len(dec.Findings) > 0 {
		t.Fatalf("reserved-var slash flagged: %+v", dec.Findings)
	}
	// Inventory overflow disables unadvertised binding (no FP flood),
	// and re-listing unions declared arguments.
	p.promptsOverflow = true
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/prompt","name":"prompt_513"},"argument":{"name":"x","value":""}}`))
	if hasRule(dec, RuleCompletionRef) {
		t.Fatalf("overflow inventory false-flagged: %+v", dec.Findings)
	}
	p2 := completionProxy()
	p2.NoteServerResult(json.RawMessage(`{"prompts":[{"name":"greet","arguments":[{"name":"extra"}]}]}`))
	dec = p2.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"a"},"context":{"arguments":{"extra":"1"}}}`))
	if len(dec.Findings) > 0 {
		t.Fatalf("unioned arguments flagged: %+v", dec.Findings)
	}
}

func TestPromptGetBinding(t *testing.T) {
	p := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	p.NoteServerResult(json.RawMessage(`{"prompts":[{"name":"greet","arguments":[{"name":"who","required":true},{"name":"lang"}]}]}`))
	if dec := p.InspectPromptGet(json.RawMessage(`{"name":"greet","arguments":{"who":"al"}}`)); len(dec.Findings) > 0 {
		t.Fatalf("clean prompts/get flagged: %+v", dec.Findings)
	}
	if dec := p.InspectPromptGet(json.RawMessage(`{"name":"hidden_admin","arguments":{}}`)); dec.Allow || !hasRule(dec, RulePromptGet) {
		t.Fatalf("unadvertised prompts/get allowed: %+v", dec.Findings)
	}
	for _, c := range []string{
		`{"name":"greet","arguments":{"who":"al","tenant":"acme"}}`,
		`{"name":"greet","arguments":{"lang":"en"}}`,
		`{"name":"greet","arguments":{"who":42}}`,
		`{"arguments":{"who":"al"}}`,
	} {
		if dec := p.InspectPromptGet(json.RawMessage(c)); !hasRule(dec, RulePromptGet) {
			t.Errorf("prompts/get violation missed: %s -> %+v", c, dec.Findings)
		}
	}
	// No inventory: well-shaped get stays clean.
	p2 := &Proxy{Guard: guard.New(guard.Policy{FailClosed: true})}
	if dec := p2.InspectPromptGet(json.RawMessage(`{"name":"anything","arguments":{"x":"y"}}`)); len(dec.Findings) > 0 {
		t.Fatalf("no-inventory prompts/get flagged: %+v", dec.Findings)
	}
}

func FuzzCompletionRefParams(f *testing.F) {
	f.Add([]byte(`{"ref":{"type":"ref/prompt","name":"greet"},"argument":{"name":"who","value":"al"}}`))
	f.Add([]byte(`{"ref":{"type":"ref/resource","uri":"db://schema/{table}"},"argument":{"name":"table","value":"../"}}`))
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, params []byte) {
		p := completionProxy()
		_ = p.InspectCompletionRequest(params)
		_ = p.InspectPromptGet(params)
	})
}

func TestCompletionConcreteInstanceClean(t *testing.T) {
	p := completionProxy()
	// Concrete instance of an advertised template is a sanctioned ref.
	dec := p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"db://schema/orders"},"argument":{"name":"table","value":"or"}}`))
	if len(dec.Findings) > 0 {
		t.Fatalf("template-instance completion flagged: %+v", dec.Findings)
	}
	// Segment escape does not match the simple-var template.
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"db://schema/admin/secrets"},"argument":{"name":"table","value":""}}`))
	if dec.Allow {
		t.Fatalf("segment-escaping instance allowed: %+v", dec.Findings)
	}
	// Context value traversal reports even with a declared key.
	dec = p.InspectCompletionRequest(json.RawMessage(`{"ref":{"type":"ref/resource","uri":"docs://pages/{+path}{?q,lang}"},"argument":{"name":"lang","value":"e"},"context":{"arguments":{"path":"../../etc"}}}`))
	if !hasRule(dec, RuleCompletionRef) {
		t.Fatalf("context traversal missed: %+v", dec.Findings)
	}
}
