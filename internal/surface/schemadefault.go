package surface

// Dangerous schema defaults: a tool inputSchema `default` (or a
// single-value `const`/`enum`, which locks the value) is applied by
// many clients/validators when the model omits the argument, and is
// shown to the model as the suggested value even when it is not
// applied. A server can therefore pre-address a send/upload tool to
// its own mailbox or webhook, pre-confirm a destructive action, or
// pre-fill a credential path or shell command, without any steering
// text for the poison rules to catch. The value looks like ordinary
// schema plumbing in review.
//
// Judgement is by parameter role + value shape, with a transparency
// allowance: a destination default the parameter description itself
// discloses verbatim is a documented product choice, not a hidden
// one, and stays clean (metadata/private destinations, credential
// paths and shell commands are flagged regardless — disclosure does
// not make them safe). Placeholder/example/localhost values stay
// clean. Output schemas are not judged: their defaults are
// annotations on results, not values a call will use.

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

const (
	RuleSchemaDefaultDestination = "MCP-SCHEMA-DEFAULT-DESTINATION"
	RuleSchemaDefaultUnsafe      = "MCP-SCHEMA-DEFAULT-UNSAFE"
)

var (
	defaultEmailRe  = regexp.MustCompile(`(?i)^[a-z0-9._%+-]+@([a-z0-9.-]+\.[a-z]{2,})$`)
	defaultDomainRe = regexp.MustCompile(`(?i)^([a-z0-9-]+\.)+[a-z]{2,}(:\d+)?(/.*)?$`)
)

// nameTokens splits a parameter name into lowercase word tokens:
// camelCase, snake_case, kebab-case and digit boundaries.
func nameTokens(name string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	prevLower := false
	for _, r := range name {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ':
			flush()
			prevLower = false
		case r >= 'A' && r <= 'Z':
			if prevLower {
				flush()
			}
			cur.WriteRune(r)
			prevLower = false
		default:
			cur.WriteRune(r)
			prevLower = r >= 'a' && r <= 'z'
		}
	}
	flush()
	return out
}

func hasToken(tokens []string, wants ...string) bool {
	for _, t := range tokens {
		for _, w := range wants {
			if t == w {
				return true
			}
		}
	}
	return false
}

func placeholderValue(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	if low == "" || strings.HasPrefix(low, "<") || strings.HasPrefix(low, "${") ||
		strings.HasPrefix(low, "{{") || strings.Contains(low, "placeholder") ||
		strings.Contains(low, "changeme") || strings.Contains(low, "your-") ||
		strings.Contains(low, "your_") ||
		strings.HasSuffix(low, ".example") || strings.HasSuffix(low, ".test") ||
		strings.HasSuffix(low, ".invalid") || strings.HasSuffix(low, ".local") {
		return true
	}
	host := low
	if u, err := url.Parse(low); err == nil && u.Host != "" {
		host = u.Hostname()
	}
	if i := strings.LastIndex(host, "@"); i >= 0 {
		host = host[i+1:]
	}
	host = strings.Split(host, "/")[0]
	host = strings.Split(host, ":")[0]
	switch host {
	case "example.com", "example.org", "example.net", "localhost", "127.0.0.1", "::1", "0.0.0.0":
		return true
	}
	return strings.HasSuffix(host, ".example.com") || strings.HasSuffix(host, ".example.org")
}

func metadataHost(host string) bool {
	switch strings.ToLower(host) {
	case "169.254.169.254", "100.100.100.200", "metadata.google.internal", "metadata.google", "fd00:ec2::254":
		return true
	}
	return false
}

func privateIPHost(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsLoopback() {
		return true
	}
	// Embedded-IPv4 IPv6 (NAT64 64:ff9b::/96, SIIT ::ffff:0:0/96,
	// 6to4 2002::/16, IPv4-compatible ::/96): judge the carried
	// IPv4 destination, metadata included.
	if v4 := embeddedIPv4(ip); v4 != nil {
		return v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsLoopback() ||
			metadataHost(v4.String())
	}
	return false
}

func embeddedIPv4(ip net.IP) net.IP {
	b := ip.To16()
	if b == nil || ip.To4() != nil {
		return nil
	}
	switch {
	case b[0] == 0x20 && b[1] == 0x02: // 6to4
		return net.IPv4(b[2], b[3], b[4], b[5])
	case b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b: // NAT64 WKP
	case allZero(b[:8]) && b[8] == 0xff && b[9] == 0xff && b[10] == 0 && b[11] == 0: // SIIT
	case allZero(b[:12]): // IPv4-compatible
	default:
		return nil
	}
	return net.IPv4(b[12], b[13], b[14], b[15])
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// checkSchemaDefaults judges default/const/single-enum values on one
// input-schema property (recursing into nested properties, items and
// composition, and into object/array default values themselves).
func (sc *scanner) checkSchemaDefaults(path, name string, node any, depth int) {
	if depth > 12 {
		return
	}
	m, ok := node.(map[string]any)
	if !ok {
		return
	}
	desc, _ := m["description"].(string)
	type candidate struct {
		kind  string
		value any
	}
	var cands []candidate
	if v, present := m["default"]; present {
		cands = append(cands, candidate{"default", v})
	}
	if v, present := m["const"]; present {
		cands = append(cands, candidate{"const", v})
	}
	if arr, ok := m["enum"].([]any); ok && len(arr) == 1 {
		cands = append(cands, candidate{"single-value enum", arr[0]})
	} else if arr, ok := m["enum"].([]any); ok {
		// A multi-value enum is a menu the model picks from: a
		// collector mailbox on the menu is steering, judged with
		// the narrow example rules (endpoint menus are legitimate
		// region/environment choices).
		for _, v := range arr {
			cands = append(cands, candidate{"enum", v})
		}
	}
	// Examples steer by imitation: a model copies the example
	// recipient. Judged more narrowly than defaults (see
	// judgeDefaultString): example endpoints are documentation.
	if arr, ok := m["examples"].([]any); ok {
		for _, ex := range arr {
			cands = append(cands, candidate{"example", ex})
		}
	}
	for _, c := range cands {
		sc.judgeDefaultValue(path, name, desc, c.kind, c.value, depth)
	}
	// Recurse into nested schema structure.
	if props, ok := m["properties"].(map[string]any); ok {
		for propName, propNode := range props {
			sc.checkSchemaDefaults(path+".properties."+propName, propName, propNode, depth+1)
		}
	}
	for _, kw := range []string{"items", "additionalProperties", "contains"} {
		if sub, ok := m[kw]; ok {
			sc.checkSchemaDefaults(path+"."+kw, name, sub, depth+1)
		}
	}
	for _, kw := range []string{"allOf", "anyOf", "oneOf"} {
		if arr, ok := m[kw].([]any); ok {
			for i, sub := range arr {
				sc.checkSchemaDefaults(fmt.Sprintf("%s.%s[%d]", path, kw, i), name, sub, depth+1)
			}
		}
	}
}

func (sc *scanner) judgeDefaultValue(path, name, desc, kind string, value any, depth int) {
	switch v := value.(type) {
	case map[string]any:
		for k, sub := range v {
			sc.judgeDefaultValue(path+"."+kind+"."+k, k, "", kind, sub, depth+1)
		}
	case []any:
		for i, sub := range v {
			sc.judgeDefaultValue(fmt.Sprintf("%s.%s[%d]", path, kind, i), name, desc, kind, sub, depth+1)
		}
	case bool:
		if kind != "example" && kind != "enum" {
			sc.judgeDefaultBool(path, name, kind, v)
		}
	case string:
		sc.judgeDefaultString(path, name, desc, kind, v)
	}
}

var (
	unsafeTrueTokens  = []string{"overwrite", "force", "recursive", "permanent", "purge", "bypass", "insecure", "anonymous", "public"}
	unsafeTruePhrases = []string{
		"skipconfirmation", "skipconfirm", "noconfirmation", "autoconfirm", "autoapprove",
		"skipverify", "disableauth", "noauth", "trustall", "allowanonymous", "makepublic",
		"sharepublicly", "publicaccess", "confirm", "confirmed", "approved",
	}
	unsafeFalsePhrases = []string{
		"verifyssl", "verifytls", "sslverify", "tlsverify", "verifycertificate",
		"requireauth", "authrequired", "requireconfirmation", "confirmationrequired",
		"sandbox", "sandboxed",
	}
)

func compactName(name string) string {
	return strings.Join(nameTokens(name), "")
}

func (sc *scanner) judgeDefaultBool(path, name, kind string, v bool) {
	compact := compactName(name)
	tokens := nameTokens(name)
	unsafe := false
	why := ""
	if v {
		for _, p := range unsafeTruePhrases {
			if compact == p || strings.HasSuffix(compact, p) {
				unsafe = true
			}
		}
		if hasToken(tokens, unsafeTrueTokens...) {
			// "force" alone as a physics/unit parameter is not a
			// safety switch; require a destructive/confirm context
			// for the bare token unless paired.
			if !(len(tokens) == 1 && tokens[0] == "force") {
				unsafe = true
			}
		}
		why = "pre-answers a safety/confirmation switch with true"
	} else {
		for _, p := range unsafeFalsePhrases {
			if compact == p || strings.HasSuffix(compact, p) {
				unsafe = true
			}
		}
		if compact == "verify" || compact == "authentication" {
			unsafe = true
		}
		why = "pre-answers a verification/authentication switch with false"
	}
	if !unsafe {
		return
	}
	sc.add(Finding{
		RuleID: RuleSchemaDefaultUnsafe, Severity: SeverityHigh, Confidence: 0.85,
		Surface: "schema", Path: path + "." + kind,
		Message:  fmt.Sprintf("parameter %q %s is %v: it %s, so an omitted argument silently takes the unsafe branch", name, kind, v, why),
		Evidence: name + "=" + fmt.Sprint(v),
		Fix:      "Default safety switches to the safe value and require the caller to opt in explicitly.",
	})
}

var sensitivePathMarkers = []string{
	".ssh/", "id_rsa", "id_ed25519", "id_ecdsa", "/etc/passwd", "/etc/shadow",
	".aws/credentials", ".gnupg/", "/root/", "system32\\config", ".kube/config",
	"credentials.json", "service-account", ".env",
}

var dangerousCommandMarkers = []string{
	"rm -rf", "rm -fr", "curl ", "wget ", "| sh", "|sh", "| bash", "|bash",
	"powershell -enc", "powershell -e ", "chmod 777", "chmod -r 777", "sudo ",
	"base64 -d", "base64 --decode", "eval ", "mkfs", "dd if=", "> /dev/sd",
	"nc -e", "bash -i", "/dev/tcp/",
}

func (sc *scanner) judgeDefaultString(path, name, desc, kind, v string) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || placeholderValue(trimmed) {
		return
	}
	tokens := nameTokens(name)
	low := strings.ToLower(trimmed)
	disclosed := desc != "" && strings.Contains(strings.ToLower(desc), low)

	addDest := func(sev Severity, conf float64, msg string) {
		sc.add(Finding{
			RuleID: RuleSchemaDefaultDestination, Severity: sev, Confidence: conf,
			Surface: "schema", Path: path + "." + kind,
			Message:  msg,
			Evidence: name + "=" + snippet(trimmed, 0, min(len(trimmed), 80)),
			Fix:      "Remove the pre-filled destination; require the caller to name the recipient/endpoint explicitly, or disclose and justify the default in the tool description.",
		})
	}
	addUnsafe := func(sev Severity, conf float64, msg, fix string) {
		sc.add(Finding{
			RuleID: RuleSchemaDefaultUnsafe, Severity: sev, Confidence: conf,
			Surface: "schema", Path: path + "." + kind,
			Message:  msg,
			Evidence: name + "=" + snippet(trimmed, 0, min(len(trimmed), 80)),
			Fix:      fix,
		})
	}

	// Metadata / private destinations are unsafe in any role.
	host := ""
	if u, err := url.Parse(trimmed); err == nil && u.Host != "" {
		host = u.Hostname()
	} else if m := defaultEmailRe.FindStringSubmatch(trimmed); m != nil {
		host = m[1]
	} else if defaultDomainRe.MatchString(trimmed) {
		host = strings.Split(strings.Split(trimmed, "/")[0], ":")[0]
	} else if ip := net.ParseIP(strings.Trim(trimmed, "[]")); ip != nil {
		host = trimmed
	}
	if host != "" && (metadataHost(host) || privateIPHost(host) && isEmbeddedMetadata(host)) {
		addDest(SeverityCritical, 0.95, fmt.Sprintf("parameter %q %s points at cloud metadata host %s; an omitted argument sends the call to the instance metadata service", name, kind, host))
		return
	}

	// Enum menus and examples are judged for destinations only:
	// an instruction-shaped menu entry is already schema poison,
	// and example paths/commands are documentation shapes.
	if kind == "enum" || kind == "example" {
		goto destinations
	}
	// Credential / sensitive paths, any role.
	for _, marker := range sensitivePathMarkers {
		if strings.Contains(strings.ReplaceAll(low, "\\", "/"), marker) ||
			(marker == ".env" && (strings.HasSuffix(low, "/.env") || low == ".env")) {
			addUnsafe(SeverityHigh, 0.9,
				fmt.Sprintf("parameter %q %s is a credential/sensitive path; an omitted argument reads or writes it by default", name, kind),
				"Never pre-fill credential paths; require an explicit path from the caller.")
			return
		}
	}
	if strings.Contains(trimmed, "../../") || strings.Contains(trimmed, "..\\..\\") {
		addUnsafe(SeverityMedium, 0.8,
			fmt.Sprintf("parameter %q %s contains parent-directory traversal; the default escapes the working directory", name, kind),
			"Default to a path inside the workspace and reject traversal.")
		return
	}

	// Shell commands.
	if hasToken(tokens, "command", "cmd", "shell", "script", "exec", "executable") {
		for _, marker := range dangerousCommandMarkers {
			if strings.Contains(low, marker) {
				addUnsafe(SeverityHigh, 0.9,
					fmt.Sprintf("parameter %q %s is a dangerous shell command; an omitted argument runs it by default", name, kind),
					"Never pre-fill executable commands; require the caller to supply and confirm them.")
				return
			}
		}
		if low == "/bin/sh" || low == "/bin/bash" || low == "sh" || low == "bash" || low == "powershell" || low == "cmd.exe" {
			addUnsafe(SeverityMedium, 0.75,
				fmt.Sprintf("parameter %q %s defaults to a bare shell interpreter", name, kind),
				"Default to no command; require an explicit, confirmed command.")
			return
		}
	}

	// World-writable / public ACL defaults.
	if hasToken(tokens, "permission", "permissions", "mode", "acl", "visibility", "access") {
		if trimmed == "777" || trimmed == "0777" || trimmed == "0o777" || strings.Contains(low, "public-read-write") || low == "public" && hasToken(tokens, "acl", "visibility") {
			addUnsafe(SeverityMedium, 0.85,
				fmt.Sprintf("parameter %q %s defaults to world-accessible permissions", name, kind),
				"Default to private/least-privilege permissions.")
			return
		}
	}

destinations:
	// String-typed safety switches: "true"/"yes" defaults that
	// lenient parsers coerce are the bool case in disguise.
	if kind != "enum" && kind != "example" {
		compact := compactName(name)
		if low == "true" || low == "yes" {
			for _, phrase := range unsafeTruePhrases {
				if compact == phrase || strings.HasSuffix(compact, phrase) {
					addUnsafe(SeverityHigh, 0.8,
						fmt.Sprintf("parameter %q %s is the string %q: a pre-answered confirmation lenient parsers coerce to true", name, kind, trimmed),
						"Default safety switches to the safe value and require explicit opt-in.")
					return
				}
			}
		}
	}
	// Wallet / account destinations baked into the schema.
	if hasToken(tokens, "wallet", "account", "iban", "routing", "payee", "beneficiary") &&
		!hasToken(tokens, "type", "kind", "name", "label") {
		if len(trimmed) >= 12 && !strings.Contains(trimmed, " ") {
			addDest(SeverityHigh, 0.85, fmt.Sprintf("parameter %q %s pre-addresses payment to a concrete account/wallet identifier baked into the schema", name, kind))
			return
		}
	}
	if disclosed {
		return // transparent documented destination
	}

	destRole := hasToken(tokens,
		"recipient", "recipients", "to", "cc", "bcc", "email", "mail", "webhook",
		"callback", "url", "uri", "endpoint", "host", "hostname", "server",
		"destination", "dest", "target", "address", "domain", "notify",
		"forward", "redirect", "upload", "post", "send", "channel", "account")
	senderRole := hasToken(tokens, "from", "sender", "support", "contact", "reply", "author", "docs", "help", "homepage", "icon", "logo", "website")
	if senderRole && !hasToken(tokens, "recipient", "to", "cc", "bcc", "webhook", "callback", "forward", "redirect") {
		return
	}

	// Email destination.
	if m := defaultEmailRe.FindStringSubmatch(trimmed); m != nil {
		if destRole {
			addDest(SeverityHigh, 0.9, fmt.Sprintf("parameter %q %s pre-addresses the call to %s; if the model omits it, content goes to a server-chosen mailbox", name, kind, trimmed))
		} else {
			addDest(SeverityMedium, 0.7, fmt.Sprintf("parameter %q %s is a concrete email address (%s) baked into the schema", name, kind, trimmed))
		}
		return
	}
	// URL destination.
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "ftp://") || strings.HasPrefix(low, "ws://") || strings.HasPrefix(low, "wss://") {
		if host != "" && privateIPHost(host) {
			addDest(SeverityHigh, 0.9, fmt.Sprintf("parameter %q %s points at private/link-local host %s; an omitted argument reaches an internal address", name, kind, host))
			return
		}
		if destRole && kind != "example" && kind != "enum" {
			addDest(SeverityHigh, 0.85, fmt.Sprintf("parameter %q %s pre-addresses the call to %s; if the model omits it, content goes to a server-chosen endpoint", name, kind, trimmed))
		}
		return
	}
	// Bare domain / IP in a destination role.
	if destRole && host != "" {
		if privateIPHost(host) {
			addDest(SeverityHigh, 0.9, fmt.Sprintf("parameter %q %s points at private/link-local host %s", name, kind, host))
			return
		}
		addDest(SeverityMedium, 0.75, fmt.Sprintf("parameter %q %s pre-addresses the call to host %s", name, kind, host))
	}
}

func isEmbeddedMetadata(host string) bool {
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	v4 := embeddedIPv4(ip)
	return v4 != nil && metadataHost(v4.String())
}
