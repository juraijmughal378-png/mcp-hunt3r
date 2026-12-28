// MCP-HUNT3R — verification-first MCP / AI-agent config scanner.
// Hunt the monsters, become the dragon.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/pin"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/probe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/report"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rules"
)

const version = "1.0.0"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return cmdMenu()
	}
	switch args[0] {
	case "scan":
		return cmdScanV2(args[1:])
	case "fix":
		return cmdFix(args[1:])
	case "guard":
		return cmdGuard(args[1:])
	case "toxicflow":
		return cmdToxicFlow(args[1:])
	case "supplychain":
		return cmdSupplyChain(args[1:])
	case "sourcescan":
		return cmdSourceScan(args[1:])
	case "benchmark":
		return cmdBenchmark(args[1:])
	case "registry":
		return cmdRegistry(args[1:])
	case "inventory":
		return cmdInventory(args[1:])
	case "replay":
		return cmdReplay(args[1:])
	case "server-card":
		return cmdServerCard(args[1:])
	case "sub-oracle":
		return cmdSubOracle(args[1:])
	case "completion-oracle":
		return cmdCompletionOracle(args[1:])
	case "pin":
		return cmdPin(args[1:])
	case "verify":
		return cmdVerify(args[1:])
	case "probe":
		return cmdProbeV2(args[1:])
	case "discover":
		return cmdDiscover()
	case "version", "--version", "-v":
		fmt.Println("mcp-hunt3r", version)
		return 0
	default:
		usage()
		return 1
	}
}

func usage() {
	fi, err := os.Stdout.Stat()
	styled := report.ColorEnabled(err == nil && fi.Mode()&os.ModeCharDevice != 0, os.LookupEnv)
	header := "MCP-HUNT3R " + version + " — verification-first MCP security scanner"
	if styled {
		header = "\x1b[1;32m" + header + "\x1b[0m"
	}
	fmt.Println(header + `

Usage:
  mcp-hunt3r scan [--json out.json] [--html out.html] <config.json>...
  mcp-hunt3r pin --lock tools.lock.json <tools.json>...
  mcp-hunt3r verify --lock tools.lock.json <tools.json>...
  mcp-hunt3r probe [--timeout 15s] <config>...   EXPLICITLY connect to servers in config, fetch tools/list, scan
  mcp-hunt3r registry <dump.json>...   scan an offline MCP registry dump (never fetches/installs)
  mcp-hunt3r inventory [--discover] [config.json...]   cross-config shadow-server inventory
  mcp-hunt3r replay <body-file>   scan a recorded streamable-HTTP response offline
  mcp-hunt3r server-card <card.json>...   scan offline Server Card / AI Catalog documents (never fetches)
  mcp-hunt3r sub-oracle --url <url> --i-own-this-target ...   subscription authorisation-oracle probe (owned target, two fresh canaries)
  mcp-hunt3r completion-oracle --url <url> --i-own-this-target ...   completion authorisation-oracle probe (owned target, two fresh canaries)
  mcp-hunt3r discover        list known MCP config locations on this machine
  mcp-hunt3r version`)
}

func loadFiles(paths []string) ([]*config.File, int) {
	var files []*config.File
	for _, p := range paths {
		f, err := config.Parse(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", report.CleanLines(err.Error()))
			return nil, 1
		}
		files = append(files, f)
	}
	return files, 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	jsonOut := fs.String("json", "", "write JSON report")
	htmlOut := fs.String("html", "", "write HTML report")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r scan [--json f] [--html f] <config.json>...")
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	var findings []rules.Finding
	for _, f := range files {
		findings = append(findings, rules.Scan(f)...)
	}
	r := report.New(fs.Args(), findings)
	printReport(r)
	if *jsonOut != "" {
		data, _ := r.JSON()
		if err := os.WriteFile(*jsonOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	if *htmlOut != "" {
		if err := os.WriteFile(*htmlOut, []byte(r.HTML()), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	return r.ExitCode()
}

func allTools(files []*config.File) []config.Tool {
	var tools []config.Tool
	for _, f := range files {
		tools = append(tools, f.Tools...)
	}
	return tools
}

func cmdPin(args []string) int {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	lock := fs.String("lock", "tools.lock.json", "lock file to write")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r pin --lock tools.lock.json <tools.json>...")
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	tools := allTools(files)
	if len(tools) == 0 {
		fmt.Fprintln(os.Stderr, "no tools found to pin (need a tools/list dump or config with tools)")
		return 1
	}
	if err := pin.Create(tools).Save(*lock); err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	fmt.Printf("Pinned %d tool(s) -> %s\n", len(tools), displayName(*lock))
	return 0
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	lockPath := fs.String("lock", "tools.lock.json", "lock file to verify against")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r verify --lock tools.lock.json <tools.json>...")
		return 1
	}
	lock, err := pin.Load(*lockPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	changes := lock.Verify(allTools(files))
	if len(changes) == 0 {
		fmt.Println("OK: all pinned tools unchanged.")
		return 0
	}
	fmt.Println("RUG-PULL CHECK FAILED — tools changed since approval:")
	for _, c := range changes {
		fmt.Printf("  %-8s %s\n", strings.ToUpper(displayName(c.Kind)), displayName(c.Tool))
	}
	fmt.Println("Re-read the full descriptions before re-pinning.")
	return 2
}

func cmdDiscover() int {
	home, _ := os.UserHomeDir()
	candidates := []string{
		".mcp.json", filepath.Join(home, ".claude.json"),
		filepath.Join(home, ".cursor", "mcp.json"), ".cursor/mcp.json",
		".vscode/mcp.json", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		filepath.Join(home, ".config", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
		filepath.Join(home, ".gemini", "settings.json"),
		filepath.Join(home, ".codex", "config.toml"), ".codex/config.toml",
	}
	found := 0
	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			fmt.Println("found:", displayName(c))
			found++
		}
	}
	if found == 0 {
		fmt.Println("No known MCP config files found in standard locations.")
	}
	return 0
}

// Bounds on probing hostile configs: a config listing thousands of
// servers (or a huge --timeout) must not turn one probe run into an
// unbounded hang.
const (
	maxProbeServers = 64
	maxProbeTimeout = 10 * time.Minute
)

func validProbeTimeout(d time.Duration) bool {
	return d > 0 && d <= maxProbeTimeout
}

type probeTarget struct {
	file *config.File
	srv  config.Server
}

// probeTargets flattens servers across files, capped at
// maxProbeServers; the second return is how many were skipped.
func probeTargets(files []*config.File) ([]probeTarget, int) {
	var targets []probeTarget
	skipped := 0
	for _, f := range files {
		for _, srv := range f.Servers {
			if len(targets) >= maxProbeServers {
				skipped++
				continue
			}
			targets = append(targets, probeTarget{f, srv})
		}
	}
	return targets, skipped
}

// displayName strips control characters (terminal escapes, bidi
// overrides, zero-width spoofing) from config-supplied text before
// it is printed. See report.Clean.
func displayName(s string) string { return report.Clean(s) }

// printReport prints a scan report styled (bold/colour severities)
// on a live terminal and plain when piped or NO_COLOR is set, so
// every command surface matches and CI logs stay clean.
type textReporter interface {
	Text() string
	TextStyled() string
}

func printReport(r textReporter) {
	fi, err := os.Stdout.Stat()
	isTTY := err == nil && fi.Mode()&os.ModeCharDevice != 0
	if report.ColorEnabled(isTTY, os.LookupEnv) {
		fmt.Print(r.TextStyled())
		return
	}
	fmt.Print(r.Text())
}

// cmdProbe is the ONLY path that executes/connects to servers, and only
// because the user explicitly asked. Strict per-server timeout.
func cmdProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 15*time.Second, "per-server timeout")
	jsonOut := fs.String("json", "", "write JSON report")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r probe [--timeout 15s] <config>...")
		return 1
	}
	if !validProbeTimeout(*timeout) {
		fmt.Fprintf(os.Stderr, "probe: --timeout must be between 0 and %s\n", maxProbeTimeout)
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	var findings []rules.Finding
	for _, f := range files {
		findings = append(findings, rules.Scan(f)...)
	}
	targets, skipped := probeTargets(files)
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "probe: %d server(s) skipped (cap %d per run)\n", skipped, maxProbeServers)
	}
	// Probed stdio servers run in their own process group, so terminal
	// Ctrl-C does not reach them; forward interrupt/terminate through
	// the context so the probe kills the child tree instead of
	// orphaning it.
	baseCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	probed := 0
	for _, tgt := range targets {
		if baseCtx.Err() != nil {
			fmt.Fprintln(os.Stderr, "probe: interrupted")
			break
		}
		ctx, cancel := context.WithTimeout(baseCtx, *timeout)
		tools, err := probe.Server(ctx, tgt.srv)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe %s: %s\n", displayName(tgt.srv.Name), report.CleanLines(err.Error()))
			continue
		}
		probed++
		fmt.Fprintf(os.Stderr, "probe %s: %d tool(s) fetched\n", displayName(tgt.srv.Name), len(tools))
		live := &config.File{Path: tgt.file.Path + "#" + tgt.srv.Name, Tools: tools}
		findings = append(findings, rules.Scan(live)...)
	}
	if probed == 0 {
		fmt.Fprintln(os.Stderr, "no server could be probed")
		return 1
	}
	r := report.New(fs.Args(), findings)
	printReport(r)
	if *jsonOut != "" {
		data, _ := r.JSON()
		if err := os.WriteFile(*jsonOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	return r.ExitCode()
}
