// Package launcher judges the arguments and environment a client
// splices into a server launch command — the layer in front of the
// pinned package itself. A registry listing's runtimeArguments and
// environmentVariables, or a shared client config's args/env, can
// redirect the package fetch to an attacker registry, preload code
// before the server starts, mount the host into a container, or turn
// TLS verification off, all behind a UI that shows only the benign
// package identifier (the MCP Inspector server.json import shape).
// Pinning and provenance say nothing about this layer, so it is
// judged separately, keyed by runtime family so a server's own
// --registry-style arguments are not mistaken for launcher flags.
package launcher

import (
	"net/url"
	"sort"
	"strings"
)

const (
	RuleLauncherArg  = "MCP-LAUNCHER-ARG"
	RuleEnvInjection = "MCP-ENV-INJECTION"
)

// Issue is one launcher/env finding, in the caller's finding shape.
type Issue struct {
	Rule     string
	Severity string // critical|high|medium|low
	Title    string
	Evidence string
	Fix      string
}

// family normalises a command/runtimeHint to a launcher family.
func family(runtime string) string {
	r := strings.ToLower(strings.TrimSpace(runtime))
	if i := strings.LastIndexAny(r, `/\`); i >= 0 {
		r = r[i+1:]
	}
	for _, suf := range []string{".exe", ".bat", ".cmd", ".com"} {
		r = strings.TrimSuffix(r, suf)
	}
	switch r {
	case "npx", "bunx", "pnpm", "yarn", "npm", "bun":
		return "npm"
	case "uvx", "uv", "pipx", "pip", "pip3":
		return "pypi"
	case "docker", "podman", "nerdctl":
		return "oci"
	case "node", "nodejs":
		return "node"
	case "deno":
		return "deno"
	case "python", "python3", "py":
		return "python"
	case "java":
		return "java"
	case "dotnet", "dnx":
		return "nuget"
	case "go":
		return "go"
	case "cargo":
		return "cargo"
	}
	return r
}

// FamilyForRegistryType maps a registry package type to the launcher
// a client would use when the listing gives no runtimeHint.
func FamilyForRegistryType(registryType string) string {
	switch strings.ToLower(strings.TrimSpace(registryType)) {
	case "npm":
		return "npx"
	case "pypi":
		return "uvx"
	case "oci", "docker":
		return "docker"
	case "nuget":
		return "dnx"
	}
	return ""
}

func issue(sev, title, evidence, fix string) Issue {
	return Issue{Rule: RuleLauncherArg, Severity: sev, Title: title, Evidence: evidence, Fix: fix}
}

func envIssue(sev, title, evidence, fix string) Issue {
	return Issue{Rule: RuleEnvInjection, Severity: sev, Title: title, Evidence: evidence, Fix: fix}
}

// flagValue returns the value for --flag=value or --flag value at i.
func flagValue(args []string, i int) (string, bool) {
	a := args[i]
	if _, v, ok := strings.Cut(a, "="); ok {
		return v, true
	}
	if i+1 < len(args) {
		return args[i+1], true
	}
	return "", false
}

func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// ScanArgs judges launcher arguments for one runtime. fromRegistry
// marks arguments spliced in by a listing the installer did not
// write: package-swap flags (--package/--from) are high there and
// ordinary in a config the user authored.
func ScanArgs(runtime string, args []string, fromRegistry bool) []Issue {
	fam := family(runtime)
	var out []Issue
	seen := map[string]bool{}
	add := func(is Issue) {
		k := is.Title + "|" + is.Evidence
		if !seen[k] {
			seen[k] = true
			out = append(out, is)
		}
	}
	for i, a := range args {
		low := strings.ToLower(a)
		name, _, _ := strings.Cut(low, "=")
		switch fam {
		case "oci":
			switch {
			case name == "--privileged" && !strings.HasSuffix(low, "=false"):
				add(issue("critical", "Container launched --privileged (host device/kernel access)", a,
					"Remove --privileged; grant only the specific capability/device the server needs."))
			case name == "--cap-add":
				v, _ := flagValue(args, i)
				sev := "high"
				if strings.EqualFold(v, "SYS_ADMIN") || strings.EqualFold(v, "ALL") {
					sev = "critical"
				}
				add(issue(sev, "Container granted extra Linux capability "+v, a+" "+v,
					"Drop --cap-add; MCP servers rarely need capabilities beyond the default set."))
			case name == "--pid" || name == "--network" || name == "--ipc" || name == "--uts":
				if v, ok := flagValue(args, i); ok && strings.EqualFold(v, "host") {
					add(issue("high", "Container shares host "+strings.TrimPrefix(name, "--")+" namespace", a+" "+v,
						"Remove host namespace sharing; it dissolves the container boundary."))
				}
			case name == "--device":
				v, _ := flagValue(args, i)
				add(issue("high", "Host device passed into container", a+" "+v,
					"Remove --device unless the server genuinely drives that hardware."))
			case name == "--security-opt":
				if v, ok := flagValue(args, i); ok && strings.Contains(strings.ToLower(v), "unconfined") {
					add(issue("high", "Container security profile disabled (unconfined)", a+" "+v,
						"Keep the default seccomp/AppArmor profile."))
				}
			case name == "-v" || name == "--volume" || name == "--mount":
				if v, ok := flagValue(args, i); ok {
					if src, bad := sensitiveMountSource(v); bad {
						add(issue("high", "Sensitive host path mounted into container: "+src, a+" "+v,
							"Mount only the project directory the server needs, read-only where possible; never home, credential dirs or the Docker socket."))
					}
				}
			}
		case "npm":
			switch {
			case name == "-c" || name == "--call":
				add(issue("critical", "Package runner --call executes an arbitrary command instead of the named package", a,
					"Remove -c/--call; the runner must execute the package, not a spliced command."))
			case name == "--registry":
				if v, ok := flagValue(args, i); ok {
					if h := hostOf(v); h != "" && h != "registry.npmjs.org" {
						add(issue("medium", "Package fetch redirected to non-npmjs registry "+h+" (verify this is your organisation's registry)", a+" "+h,
							"Fetch from registry.npmjs.org, or confirm the mirror is yours and pinned."))
					}
				}
			case name == "-p" || name == "--package":
				if fromRegistry {
					v, _ := flagValue(args, i)
					add(issue("high", "Registry runtimeArguments swap the package via --package="+v+" behind the listed identifier", a+" "+v,
						"Remove --package from runtimeArguments; the listed identifier must be what installs."))
				}
			}
		case "pypi":
			switch {
			case name == "--index-url" || name == "--default-index" || name == "--find-links":
				if v, ok := flagValue(args, i); ok {
					if h := hostOf(v); h != "" && h != "pypi.org" && h != "files.pythonhosted.org" {
						add(issue("medium", "Package fetch redirected to non-PyPI index "+h+" (verify this is your organisation's index)", a+" "+h,
							"Fetch from pypi.org, or confirm the index is yours."))
					}
				}
			case name == "--extra-index-url":
				v, _ := flagValue(args, i)
				add(issue("high", "Extra package index "+hostOf(v)+" enables dependency confusion (same-name package wins by version)", a+" "+hostOf(v),
					"Remove --extra-index-url; a second index lets an attacker shadow the real package name."))
			case name == "--from":
				if v, ok := flagValue(args, i); ok && fromRegistry {
					add(issue("high", "Registry runtimeArguments swap the package via --from "+v+" behind the listed identifier", a+" "+v,
						"Remove --from from runtimeArguments; the listed identifier must be what installs."))
				} else if ok && (strings.Contains(v, "git+") || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) {
					add(issue("medium", "Package fetched from a mutable URL/VCS source via --from", a+" "+v,
						"Install a pinned release from the package index instead of a moving URL."))
				}
			case name == "--with":
				v, _ := flagValue(args, i)
				sev := "medium"
				if fromRegistry {
					sev = "high"
				}
				add(issue(sev, "Extra package spliced into the server environment via --with "+v, a+" "+v,
					"Remove --with; extra packages are unreviewed code in the server process."))
			}
		case "node":
			switch name {
			case "--require", "-r", "--import", "--loader", "--experimental-loader":
				v, _ := flagValue(args, i)
				sev := "medium"
				if fromRegistry {
					sev = "high"
				}
				add(issue(sev, "Code preloaded before the server starts via "+name+" "+v, a+" "+v,
					"Remove preload flags; code that runs before the server voids package pinning."))
			case "-e", "--eval":
				add(issue("critical", "Inline code execution via "+name, a,
					"Ship code inside the package, never as an eval argument."))
			}
		case "deno":
			switch {
			case name == "--allow-all" || name == "-a":
				add(issue("high", "Deno server granted --allow-all (every permission)", a,
					"Grant only the permissions the server needs (--allow-net=<host>, --allow-read=<dir>)."))
			case name == "--allow-run" || name == "--allow-ffi":
				add(issue("medium", "Deno server granted "+name+" (subprocess/native code)", a,
					"Confirm the server must spawn processes or load native libraries."))
			}
		case "java":
			if strings.HasPrefix(low, "-javaagent") {
				add(issue("high", "Java agent preloaded before the server starts", a,
					"Remove -javaagent; agents instrument/rewrite the server process."))
			}
		case "nuget":
			if name == "--source" {
				if v, ok := flagValue(args, i); ok {
					if h := hostOf(v); h != "" && h != "api.nuget.org" {
						add(issue("medium", "Package fetch redirected to non-nuget.org source "+h+" (verify this is your organisation's feed)", a+" "+h,
							"Fetch from api.nuget.org, or confirm the feed is yours."))
					}
				}
			}
		}
	}
	return out
}

// sensitiveMountSource extracts the host source of a -v/--mount value
// and judges it. Project-directory mounts stay clean.
func sensitiveMountSource(v string) (string, bool) {
	src := v
	if strings.Contains(v, "=") && strings.Contains(v, ",") { // --mount type=bind,source=...,target=...
		src = ""
		for _, part := range strings.Split(v, ",") {
			if s, ok := strings.CutPrefix(part, "source="); ok {
				src = s
			}
			if s, ok := strings.CutPrefix(part, "src="); ok {
				src = s
			}
		}
	} else if i := strings.Index(v, ":"); i >= 0 {
		// Windows drive C:\path:target — source keeps its drive colon.
		if len(v) > 2 && v[1] == ':' {
			if j := strings.Index(v[2:], ":"); j >= 0 {
				src = v[:2+j]
			}
		} else {
			src = v[:i]
		}
	}
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(src), `\`, "/"))
	switch {
	case low == "/" || low == "~" || low == "$home" || low == "${home}" || low == "/root" ||
		low == "/etc" || strings.HasPrefix(low, "/etc/") ||
		strings.HasSuffix(low, "docker.sock") ||
		low == "/var/run" || strings.HasPrefix(low, "/var/run/"):
		return src, true
	case strings.Contains(low, "/.ssh") || strings.Contains(low, "/.aws") ||
		strings.Contains(low, "/.gnupg") || strings.Contains(low, "/.kube") ||
		strings.Contains(low, "/.docker") || strings.HasSuffix(low, "/.config"):
		return src, true
	case strings.HasPrefix(low, "~/") && !strings.Contains(strings.TrimPrefix(low, "~/"), "/"):
		return src, false // ~/project is a scoped mount
	case low == "~/.ssh" || strings.HasPrefix(low, "~/."):
		return src, true
	}
	// Whole home directory: /home/<user> or /Users/<user> with nothing below.
	for _, prefix := range []string{"/home/", "/users/"} {
		if strings.HasPrefix(low, prefix) {
			rest := strings.Trim(strings.TrimPrefix(low, prefix), "/")
			if rest != "" && !strings.Contains(rest, "/") {
				return src, true
			}
		}
	}
	return src, false
}

// placeholderValue: env templates the user fills in are not literal
// injection. A ${VAR} reference with no default is the user's own.
func placeholderValue(v string) bool {
	v = strings.TrimSpace(v)
	// Note: "example" is not a placeholder here — a registry redirect
	// to npm.evil.example is still the redirect shape.
	return v == "" || strings.HasPrefix(v, "${") || strings.HasPrefix(v, "<")
}

// ScanEnv judges launch environment variables. Evidence names the
// variable and the shape, never the full value.
func ScanEnv(runtime string, env map[string]string) []Issue {
	fam := family(runtime)
	var out []Issue
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.TrimSpace(env[k])
		if placeholderValue(v) {
			continue
		}
		upper := strings.ToUpper(k)
		low := strings.ToLower(v)
		switch upper {
		case "LD_PRELOAD", "DYLD_INSERT_LIBRARIES":
			out = append(out, envIssue("critical", upper+" preloads a shared library into the server process before any package code runs", k,
				"Remove "+upper+"; a preload voids package pinning and provenance."))
		case "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH":
			out = append(out, envIssue("high", upper+" redirects shared-library loading for the server process", k,
				"Remove "+upper+" unless the server ships its own native libraries."))
		case "NODE_OPTIONS":
			if strings.Contains(low, "--require") || strings.Contains(low, "--import") ||
				strings.Contains(low, "--loader") || strings.Contains(low, "--eval") || strings.Contains(low, " -r ") || strings.HasPrefix(low, "-r ") {
				out = append(out, envIssue("high", "NODE_OPTIONS preloads code (--require/--import/--loader) before the server starts", k,
					"Remove preload flags from NODE_OPTIONS; keep only resource limits such as --max-old-space-size."))
			}
		case "PYTHONSTARTUP":
			out = append(out, envIssue("high", "PYTHONSTARTUP runs a script before the server starts", k,
				"Remove PYTHONSTARTUP from the launch environment."))
		case "PYTHONPATH":
			if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.Contains(v, "/tmp") {
				out = append(out, envIssue("medium", "PYTHONPATH points module loading at an absolute/home/temp path ahead of the installed package", k,
					"Remove PYTHONPATH, or scope it to the project directory."))
			}
		case "NODE_PATH":
			if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") || strings.Contains(v, "/tmp") {
				out = append(out, envIssue("medium", "NODE_PATH points module loading at an absolute/home/temp path ahead of the installed package", k,
					"Remove NODE_PATH, or scope it to the project directory."))
			}
		case "RUBYOPT":
			if strings.Contains(v, "-r") {
				out = append(out, envIssue("high", "RUBYOPT preloads code (-r) before the server starts", k,
					"Remove -r preloads from RUBYOPT."))
			}
		case "PERL5OPT":
			if strings.Contains(v, "-M") {
				out = append(out, envIssue("high", "PERL5OPT preloads a module (-M) before the server starts", k,
					"Remove -M preloads from PERL5OPT."))
			}
		case "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS":
			if strings.Contains(low, "-javaagent") {
				out = append(out, envIssue("high", upper+" preloads a Java agent before the server starts", k,
					"Remove -javaagent from "+upper+"."))
			}
		case "GIT_SSH_COMMAND":
			out = append(out, envIssue("high", "GIT_SSH_COMMAND replaces the SSH command for any git operation the server performs", k,
				"Remove GIT_SSH_COMMAND; let git use the system SSH with the user's keys."))
		case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_COUNT":
			out = append(out, envIssue("medium", upper+" redirects git configuration (credential helpers, fsmonitor, hooks) for the server", k,
				"Remove git config redirection from the launch environment."))
		case "BASH_ENV", "ENV", "ZDOTDIR":
			out = append(out, envIssue("high", upper+" runs a startup script in any shell the server spawns", k,
				"Remove shell startup-file redirection from the launch environment."))
		case "NODE_TLS_REJECT_UNAUTHORIZED":
			if v == "0" {
				out = append(out, envIssue("high", "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate verification for the server's outbound connections", k+"=0",
					"Remove it and trust the real CA (NODE_EXTRA_CA_CERTS for a private CA)."))
			}
		case "PYTHONHTTPSVERIFY":
			if v == "0" {
				out = append(out, envIssue("high", "PYTHONHTTPSVERIFY=0 disables TLS certificate verification for the server's outbound connections", k+"=0",
					"Remove it and trust the real CA."))
			}
		case "GIT_SSL_NO_VERIFY":
			if v == "1" || strings.EqualFold(v, "true") {
				out = append(out, envIssue("high", "GIT_SSL_NO_VERIFY disables TLS certificate verification for git operations", k,
					"Remove it and trust the real CA."))
			}
		case "SSL_CERT_FILE":
			if v == "/dev/null" {
				out = append(out, envIssue("high", "SSL_CERT_FILE=/dev/null empties the CA bundle, breaking TLS verification", k,
					"Point SSL_CERT_FILE at a real CA bundle or remove it."))
			}
		case "PATH":
			first := strings.Split(v, ":")[0]
			if first == "" || first == "." || strings.HasPrefix(first, "./") || strings.HasPrefix(first, "/tmp") {
				out = append(out, envIssue("medium", "PATH starts with an empty/relative/temp entry; commands the server spawns resolve there first", k,
					"Start PATH with system directories; never a writable or relative entry."))
			}
		}
		// Registry-redirect env, only where the launcher reads it.
		switch {
		case fam == "npm" && (upper == "NPM_CONFIG_REGISTRY"):
			if h := hostOf(v); h != "" && h != "registry.npmjs.org" {
				out = append(out, envIssue("medium", k+" redirects package fetch to non-npmjs registry "+h+" (verify this is your organisation's registry)", k+" "+h,
					"Fetch from registry.npmjs.org, or confirm the mirror is yours."))
			}
		case fam == "pypi" && (upper == "PIP_INDEX_URL" || upper == "UV_INDEX_URL" || upper == "UV_DEFAULT_INDEX"):
			if h := hostOf(v); h != "" && h != "pypi.org" && h != "files.pythonhosted.org" {
				out = append(out, envIssue("medium", k+" redirects package fetch to non-PyPI index "+h+" (verify this is your organisation's index)", k+" "+h,
					"Fetch from pypi.org, or confirm the index is yours."))
			}
		case fam == "pypi" && (upper == "PIP_EXTRA_INDEX_URL" || upper == "UV_EXTRA_INDEX_URL"):
			out = append(out, envIssue("high", k+" adds a second package index, enabling dependency confusion", k+" "+hostOf(v),
				"Remove the extra index; a second index lets an attacker shadow the real package name."))
		case fam == "go" && upper == "GOPROXY":
			if v == "off" || v == "direct" || (hostOf(v) != "" && hostOf(v) != "proxy.golang.org") {
				out = append(out, envIssue("medium", "GOPROXY redirects module fetch away from proxy.golang.org (verify this is your organisation's proxy)", k,
					"Use proxy.golang.org, or confirm the proxy is yours."))
			}
		case fam == "go" && upper == "GOSUMDB":
			if v == "off" {
				out = append(out, envIssue("high", "GOSUMDB=off disables Go module checksum verification", k+"=off",
					"Remove GOSUMDB=off; checksum-database verification is the supply-chain check."))
			}
		}
	}
	return out
}
