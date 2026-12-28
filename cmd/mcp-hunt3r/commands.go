package main

// Integration commands (v1.0): unified scan with baseline/policy/
// SARIF, fix, guard, toxicflow, supplychain, sourcescan, benchmark.
// Wiring in main.go run(): route "scan" to cmdScanV2 and add cases
// for the new commands (see INTEGRATION.md). scan never executes
// servers; guard and probe are the explicit-execution paths.

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	iofs "io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/benchmark"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/ci"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/collect"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/fix"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guardproxy"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/httpprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/integrate"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/inventory"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/registry"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/report"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rpcprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rules"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/servercard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/sourcescan"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/supplychain"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/toxicflow"
)

// rulesToCI converts original rules findings, minting stable
// fingerprints so baselines and SARIF work across old and new rules.
func rulesToCI(in []rules.Finding) []ci.Finding {
	out := make([]ci.Finding, 0, len(in))
	for _, f := range in {
		path := f.Tool
		out = append(out, ci.Finding{
			RuleID: f.Rule, Severity: strings.ToLower(string(f.Severity)), Confidence: 1,
			Server: f.Server, Surface: "config", Path: path, Message: f.Title,
			Evidence: f.Evidence, Fix: f.Fix,
			Fingerprint: integrate.Fingerprint(f.Rule, f.Server, path, f.Evidence),
		})
	}
	return out
}

// toolsByServer groups config tools for surface/toxicflow analysis.
func toolsByServer(files []*config.File) map[string][]config.Tool {
	byServer := map[string][]config.Tool{}
	for _, f := range files {
		for _, t := range f.Tools {
			name := t.Server
			if name == "" {
				name = "(unnamed)"
			}
			byServer[name] = append(byServer[name], t)
		}
	}
	return byServer
}

// analyseFiles runs every offline analyser over parsed configs.
// It never executes or connects to the servers described.
func analyseFiles(files []*config.File) (findings []ci.Finding, coverage, notChecked []string) {
	for _, f := range files {
		findings = append(findings, rulesToCI(rules.Scan(f))...)
		for _, s := range f.Servers {
			if s.Disabled {
				continue
			}
			obs := authprobe.Observation{Server: s.Name, URL: s.URL, Transport: "stdio"}
			if s.URL != "" {
				obs.Transport = "streamable-http"
				if s.OAuth {
					yes := true
					obs.AuthRequired = &yes
				}
			}
			res := authprobe.Check(obs)
			findings = append(findings, integrate.FromAuthProbe(res.Findings)...)
			for _, n := range res.NotChecked {
				notChecked = append(notChecked, s.Name+": "+n)
			}
		}
	}
	byServer := toolsByServer(files)
	var setup toxicflow.Setup
	for name, tools := range byServer {
		surf := surface.ServerSurface{Server: name}
		tfServer := toxicflow.Server{Name: name}
		for _, t := range tools {
			var icons []surface.Icon
			_ = json.Unmarshal(t.Icons, &icons)
			var annotations map[string]any
			_ = json.Unmarshal(t.Annotations, &annotations)
			var meta map[string]any
			_ = json.Unmarshal(t.Meta, &meta)
			surf.Tools = append(surf.Tools, surface.Tool{
				Name: t.Name, Title: t.Title, Description: t.Description,
				InputSchema: t.InputSchema, OutputSchema: t.OutputSchema,
				Icons: icons, Annotations: annotations, Meta: meta,
			})
			tfServer.Tools = append(tfServer.Tools, toxicflow.Tool{
				Name: t.Name, Description: t.Description, InputSchema: t.InputSchema,
			})
		}
		res := surface.Scan(surf, surface.DefaultOptions())
		findings = append(findings, integrate.FromSurface(res.Findings)...)
		coverage = append(coverage, fmt.Sprintf("%s: %d tool(s) surface-scanned offline; prompts/resources not fetched (probe collects them)",
			name, res.Coverage.ToolsScanned))
		setup.Servers = append(setup.Servers, tfServer)
	}
	if len(setup.Servers) > 0 {
		tf := toxicflow.Analyse(setup)
		findings = append(findings, integrate.FromToxicFlow(tf.Findings)...)
		findings = append(findings, integrate.FromToxicFlow(chainFindings(setup))...)
		for _, r := range tf.Risks {
			coverage = append(coverage, fmt.Sprintf("%s: toxic-flow risk %d/100 (%s)", r.Server, r.Score, r.Level))
		}
	}
	findings = append(findings, integrate.FromSupplyChain(
		supplychain.Check(packagesFromFiles(files), nil, supplychain.Options{}))...)
	// Cross-file shadow inventory: the same name resolving to
	// different servers in different clients is invisible to every
	// per-file analyser, so the unified scan runs it too. Disabled-
	// server notes are inventory-command detail, not scan noise.
	inv := inventory.Scan(files, inventory.Options{})
	for _, f := range inv.Findings {
		if f.RuleID != inventory.RuleDisabledPresent {
			findings = append(findings, integrate.FromInventory([]inventory.Finding{f})...)
		}
	}
	coverage = append(coverage, fmt.Sprintf("shadow inventory: %d server occurrence(s) across %d file(s)", len(inv.Servers), inv.Files))
	notChecked = append(notChecked, "registry metadata not fetched during offline scan (supply-chain provenance/integrity verified only when metadata is supplied)")
	return integrate.Dedupe(findings), coverage, notChecked
}

func chainFindings(setup toxicflow.Setup) []toxicflow.Finding {
	var out []toxicflow.Finding
	for _, c := range toxicflow.AnalyseChains(setup, 4) {
		out = append(out, toxicflow.Finding{
			RuleID: c.RuleID, Severity: c.Severity, Confidence: c.Confidence,
			Surface: "toxicflow", Path: strings.Join(c.Chain, " -> "),
			Message: c.Message, Fix: c.Fix,
			Fingerprint: c.Fingerprint, Tools: c.Chain,
		})
	}
	return out
}

// packagesFromFiles extracts package references from server launchers.
func packagesFromFiles(files []*config.File) []supplychain.Package {
	var pkgs []supplychain.Package
	for _, f := range files {
		for _, s := range f.Servers {
			if s.Disabled {
				continue
			}
			base := filepath.Base(s.Command)
			args := s.Args
			skipFlags := func() string {
				for _, a := range args {
					if !strings.HasPrefix(a, "-") {
						return a
					}
				}
				return ""
			}
			switch base {
			case "npx", "bunx", "pnpm":
				if spec := skipFlags(); spec != "" {
					name, version := splitSpec(spec)
					pkgs = append(pkgs, supplychain.Package{Server: s.Name, Ecosystem: "npm", Name: name, Version: version})
				}
			case "uvx", "pipx":
				if spec := skipFlags(); spec != "" {
					name, version := splitSpec(strings.Replace(spec, "==", "@", 1))
					pkgs = append(pkgs, supplychain.Package{Server: s.Name, Ecosystem: "pypi", Name: name, Version: version})
				}
			case "docker":
				for i, a := range args {
					if a == "run" && i+1 < len(args) {
						for _, rest := range args[i+1:] {
							if !strings.HasPrefix(rest, "-") {
								name, version := splitSpec(rest)
								pkgs = append(pkgs, supplychain.Package{Server: s.Name, Ecosystem: "docker", Name: name, Version: version, Source: rest})
								break
							}
						}
					}
				}
			}
			for _, a := range args {
				if strings.HasPrefix(a, "git+") || strings.HasPrefix(a, "https://") && strings.HasSuffix(a, ".git") {
					pkgs = append(pkgs, supplychain.Package{Server: s.Name, Ecosystem: "git", Name: a, Source: a})
				}
			}
		}
	}
	return pkgs
}

func splitSpec(spec string) (name, version string) {
	if i := strings.LastIndex(spec, "@"); i > 0 {
		return spec[:i], spec[i+1:]
	}
	if i := strings.LastIndex(spec, ":"); i > 0 && !strings.Contains(spec[i+1:], "/") {
		return spec[:i], spec[i+1:]
	}
	return spec, ""
}

// cmdScanV2 is the unified offline scan.
func cmdScanV2(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	jsonOut := fs.String("json", "", "write JSON report")
	htmlOut := fs.String("html", "", "write HTML report")
	sarifOut := fs.String("sarif", "", "write SARIF 2.1.0 report")
	baselinePath := fs.String("baseline", "", "baseline file of accepted findings")
	policyPath := fs.String("policy", "", "policy file (failOn, disabled rules, overrides)")
	writeBaseline := fs.String("write-baseline", "", "write a starter baseline for current findings")
	failOn := fs.String("fail-on", "", "severity at/above which CI fails hard (critical|high|medium|low)")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r scan [--json f] [--html f] [--sarif f] [--baseline f] [--policy f] [--write-baseline f] [--fail-on sev] <config.json>...")
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	findings, coverage, notChecked := analyseFiles(files)

	policy := ci.Policy{Version: 1}
	if *policyPath != "" {
		data, err := os.ReadFile(*policyPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		if policy, err = ci.ParsePolicy(data); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	if *failOn != "" {
		policy.FailOn = *failOn
	}
	kept := ci.ApplyPolicy(findings, policy).Kept

	var suppressed []ci.Finding
	if *baselinePath != "" {
		data, err := os.ReadFile(*baselinePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		base, err := ci.ParseBaseline(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		res := ci.ApplyBaseline(kept, base, time.Now())
		kept, suppressed = res.Kept, res.Suppressed
		for _, e := range res.Expired {
			fmt.Fprintf(os.Stderr, "baseline entry expired and no longer suppresses: %s (%s)\n", displayName(e.Fingerprint), displayName(e.Reason))
		}
		for _, e := range res.Unused {
			fmt.Fprintf(os.Stderr, "baseline entry unused (finding gone?): %s\n", displayName(e.Fingerprint))
		}
	}
	if *writeBaseline != "" {
		data, err := json.MarshalIndent(ci.NewBaseline(kept), "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		if err := os.WriteFile(*writeBaseline, data, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		fmt.Fprintf(os.Stderr, "starter baseline written to %s — replace every TODO reason before committing\n", displayName(*writeBaseline))
	}

	r := integrate.New(fs.Args(), kept, suppressed, coverage, notChecked, policy)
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
	if *sarifOut != "" {
		data, err := ci.SARIF(kept, suppressed, version)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		if err := os.WriteFile(*sarifOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	return r.ExitCode()
}

// cmdFix plans safe fixes, shows the redacted diff first, and only
// writes with --apply (keeping a .bak backup for easy revert).
func cmdFix(args []string) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	apply := fs.Bool("apply", false, "apply the planned fixes (backup written to <file>.bak)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r fix [--apply] <config.json>")
		return 1
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	res, err := fix.Plan(data, fix.Options{})
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	if len(res.Changes) == 0 {
		fmt.Println("No safe fixes to apply.")
		return 0
	}
	for _, c := range res.Changes {
		fmt.Printf("[%s] %s: %s\n", displayName(c.Kind), displayName(c.Server), displayName(c.Description))
	}
	fmt.Println(report.CleanLines(res.Diff))
	if !*apply {
		fmt.Println("Dry run only. Re-run with --apply to write (a .bak backup is kept).")
		return 0
	}
	if err := os.WriteFile(path+".bak", data, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	if err := os.WriteFile(path, []byte(res.Proposed), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	fmt.Printf("Applied. Backup at %s.bak — rotate any secret that was moved to an env reference.\n", displayName(path))
	return 0
}

// cmdToxicFlow prints capability classification, flows, chains, risks.
func cmdToxicFlow(args []string) int {
	fs := flag.NewFlagSet("toxicflow", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r toxicflow <config.json>...")
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	var setup toxicflow.Setup
	for name, tools := range toolsByServer(files) {
		srv := toxicflow.Server{Name: name}
		for _, t := range tools {
			srv.Tools = append(srv.Tools, toxicflow.Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
		}
		setup.Servers = append(setup.Servers, srv)
	}
	res := toxicflow.Analyse(setup)
	for _, ct := range res.Tools {
		fmt.Printf("%s/%s: %v\n", displayName(ct.Server), displayName(ct.Tool), ct.Capabilities)
	}
	findings := integrate.FromToxicFlow(append(res.Findings, chainFindings(setup)...))
	r := integrate.New(fs.Args(), findings, nil, nil, nil, ci.Policy{})
	printReport(r)
	for _, risk := range res.Risks {
		fmt.Printf("risk %s: %d/100 (%s)\n", displayName(risk.Server), risk.Score, displayName(risk.Level))
		for _, c := range risk.Contributions {
			fmt.Printf("  %+d %s — %s\n", c.Points, displayName(c.Label), displayName(c.Detail))
		}
	}
	return r.ExitCode()
}

// cmdSupplyChain checks launcher packages and can emit an SBOM.
func cmdSupplyChain(args []string) int {
	fs := flag.NewFlagSet("supplychain", flag.ContinueOnError)
	sbomOut := fs.String("sbom", "", "write CycloneDX SBOM (AIBOM properties included)")
	requireProv := fs.Bool("require-provenance", false, "flag packages without provenance attestation")
	metaPath := fs.String("registry-meta", "", "JSON file of registry metadata keyed by package name (offline verification)")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r supplychain [--sbom f] [--require-provenance] <config.json>...")
		return 1
	}
	files, code := loadFiles(fs.Args())
	if code != 0 {
		return code
	}
	pkgs := packagesFromFiles(files)
	var meta map[string]supplychain.RegistryMeta
	if *metaPath != "" {
		data, err := os.ReadFile(*metaPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		if err := json.Unmarshal(data, &meta); err != nil {
			fmt.Fprintln(os.Stderr, "registry-meta:", report.CleanLines(err.Error()))
			return 1
		}
	}
	findings := integrate.FromSupplyChain(supplychain.Check(pkgs, meta,
		supplychain.Options{RequireProvenance: *requireProv}))
	r := integrate.New(fs.Args(), findings, nil,
		[]string{fmt.Sprintf("%d package reference(s) checked; inventory hash %s", len(pkgs), supplychain.InventoryHash(pkgs))},
		[]string{"registry metadata not fetched (offline)"}, ci.Policy{})
	printReport(r)
	if *sbomOut != "" {
		data, err := supplychain.SBOM(pkgs, version, true)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		if err := os.WriteFile(*sbomOut, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	return r.ExitCode()
}

// cmdSourceScan scans a source tree (JS/TS/Python/Go), capped.
func cmdSourceScan(args []string) int {
	fs := flag.NewFlagSet("sourcescan", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r sourcescan <dir|file>...")
		return 1
	}
	const maxFiles, maxBytes = 2000, 1 << 20
	var src []sourcescan.File
	for _, root := range fs.Args() {
		err := filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" || d.Name() == "vendor" {
					return iofs.SkipDir
				}
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".js", ".ts", ".mjs", ".cjs", ".py", ".go":
			default:
				return nil
			}
			if len(src) >= maxFiles {
				return fmt.Errorf("source file cap %d reached", maxFiles)
			}
			info, err := d.Info()
			if err != nil || info.Size() > maxBytes {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			src = append(src, sourcescan.File{Path: path, Content: string(data)})
			return nil
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	findings := integrate.FromSourceScan(sourcescan.ScanFiles(src))
	r := integrate.New(fs.Args(), findings, nil,
		[]string{fmt.Sprintf("%d source file(s) scanned (pattern analysis, not full taint tracking)", len(src))}, nil, ci.Policy{})
	printReport(r)
	return r.ExitCode()
}

// cmdBenchmark scores a labelled corpus and prints precision/recall.
func cmdBenchmark(args []string) int {
	fs := flag.NewFlagSet("benchmark", flag.ContinueOnError)
	exportStatic := fs.String("export-static", "", "also export identical advertised tools/prompts/resources + labels to this dir for offline comparison with text-only scanners")
	scoreStatic := fs.String("score-static", "", "score MCP-HUNT3R itself on a frozen --export-static dir (shared surface only) and exit")
	if err := fs.Parse(args); err != nil || (fs.NArg() != 1 && *scoreStatic == "") {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r benchmark [--export-static dir] <corpus.json> | benchmark --score-static dir")
		return 1
	}
	if *scoreStatic != "" {
		score, err := benchmark.ScoreStaticExport(*scoreStatic)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		fmt.Printf("static export %s: %d shared case(s), precision %.3f recall %.3f (tp %d fp %d fn %d)\n",
			displayName(*scoreStatic), score.SharedCases, score.Precision(), score.Recall(),
			score.TruePos, score.FalsePos, score.FalseNeg)
		for _, m := range score.Misses {
			fmt.Println("  " + displayName(m))
		}
		return 0
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	corpus, err := benchmark.ParseCorpus(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	if *exportStatic != "" {
		labels, err := benchmark.ExportStatic(corpus, ".", *exportStatic)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		shared := 0
		for _, l := range labels {
			if l.SharedSurface {
				shared++
			}
		}
		fmt.Printf("exported static comparison input to %s (%d/%d cases have a shared advertised-text surface)\n",
			displayName(*exportStatic), shared, len(labels))
	}
	ran, err := benchmark.Run(corpus, ".")
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	rep := benchmark.Score(ran)
	fmt.Printf("corpus: %d case(s)\noverall precision %.3f recall %.3f F1 %.3f\n",
		len(corpus.Cases), rep.Precision, rep.Recall, rep.F1)
	for _, m := range rep.Rules {
		fmt.Printf("  %s precision %.3f recall %.3f (tp %d fp %d fn %d)\n",
			displayName(m.RuleID), m.Precision, m.Recall, m.TruePos, m.FalsePos, m.FalseNeg)
	}
	return 0
}

// cmdGuard runs a stdio MCP server behind the runtime guard.
// Explicit execution, like probe: the user names the command.
func cmdGuard(args []string) int {
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	pinsPath := fs.String("pins", "", "approved tool pin set (JSON); drift is reported on tools/list")
	auditPath := fs.String("audit", "", "append guard audit entries (JSONL, verdicts only)")
	failOpen := fs.Bool("fail-open", false, "allow on guard error instead of blocking (default fail-closed)")
	stripCaps := fs.String("strip-caps", "", "comma-separated client capabilities to hide from the server (sampling,elicitation,roots)")
	maxElicit := fs.Int("max-elicitations", 20, "per-session cap on server elicitation requests (0 = unlimited)")
	maxSampling := fs.Int("max-sampling", 50, "per-session cap on server sampling requests (0 = unlimited)")
	maxLogs := fs.Int("max-logs", 200, "per-session cap on server log notifications")
	declaredRoot := fs.String("declared-root", "", "operator-declared root URI; roots results outside it are blocked")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r guard [--pins f] [--audit f] [--fail-open] [--strip-caps sampling,roots] [--declared-root file:///project] -- <server command> [args...]")
		return 1
	}
	g := guard.New(guard.Policy{FailClosed: !*failOpen})
	proxy := &guardproxy.Proxy{Guard: g,
		MaxElicitations: *maxElicit, MaxSamplingRequests: *maxSampling, MaxLogMessages: *maxLogs,
		OnDrift: func(drift []guard.Finding) {
			for _, f := range drift {
				fmt.Fprintf(os.Stderr, "guard: drift [%s] %s %s\n", f.Severity, displayName(f.RuleID), displayName(f.Path))
			}
		},
		OnClientCap: func(method string, findings []guard.Finding) {
			for _, f := range findings {
				fmt.Fprintf(os.Stderr, "guard: %s [%s] %s %s\n", displayName(method), f.Severity, displayName(f.RuleID), displayName(f.Path))
			}
		}}
	if *stripCaps != "" {
		proxy.StripCaps = strings.Split(*stripCaps, ",")
	}
	if *declaredRoot != "" {
		proxy.DeclaredRoots = []surface.Root{{URI: *declaredRoot}}
	}
	if *pinsPath != "" {
		pins, err := guardproxy.LoadPins(*pinsPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "guard: pins: %s\n", report.CleanLines(err.Error()))
			return 1
		}
		proxy.Pins = pins
	}

	cmd := exec.Command(fs.Arg(0), fs.Args()[1:]...)
	childIn, err := cmd.StdinPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	childOut, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	// Both directions write to stdout (client replies) and to the
	// child's stdin (forwarded calls + refusals): serialise each
	// stream so JSON-RPC lines can never interleave mid-line.
	stdout := &lockedWriter{w: os.Stdout}
	childStdin := &lockedWriter{w: childIn}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = proxy.ForwardClient(os.Stdin, childStdin, stdout)
		_ = childIn.Close()
	}()
	go func() {
		defer wg.Done()
		_, _ = proxy.ForwardServer(childOut, stdout, childStdin, nil)
	}()
	wg.Wait()
	_ = cmd.Wait()
	// pins are loaded before proxying below
	if *auditPath != "" {
		if err := guardproxy.AppendAudit(*auditPath, g.Audit.Entries()); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	return 0
}

type lockedWriter struct {
	mu sync.Mutex
	w  interface{ Write([]byte) (int, error) }
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// cmdProbeV2 is the explicit-probe path: it starts each named stdio
// server, collects the full surface (instructions, tools, prompts,
// resources, templates) with pagination caps, and surface-scans it.
// Remote (URL) servers keep using the existing probe transport.
func cmdProbeV2(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	timeout := fs.Duration("timeout", 15*time.Second, "per-server timeout")
	jsonOut := fs.String("json", "", "write JSON report")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r probe [--timeout 15s] [--json f] <config>...")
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
	findings, coverage, notChecked := analyseFiles(files)
	targets, skipped := probeTargets(files)
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "probe: %d server(s) skipped (cap %d per run)\n", skipped, maxProbeServers)
	}
	probed := 0
	for _, tgt := range targets {
		if tgt.srv.Disabled {
			continue
		}
		if tgt.srv.Command == "" && tgt.srv.URL != "" {
			// Explicit probe invocation is the authorization; the plan
			// caps requests and timeout in code.
			plan := authprobe.ProbePlan{Target: tgt.srv.URL, Authorized: true,
				Checks:      []string{"initialize", "tools-list", "prompts-list", "resources-list", "oauth-discovery", "origin-host-headers", "header-routing"},
				MaxRequests: 50, Timeout: *timeout}
			client, err := httpprobe.New(tgt.srv.URL, tgt.srv.Headers, plan)
			if err != nil {
				fmt.Fprintf(os.Stderr, "probe %s: %s\n", displayName(tgt.srv.Name), report.CleanLines(err.Error()))
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			assembled, err := client.Collect(ctx, tgt.srv.Name, collect.Limits{})
			if err == nil {
				probed++
				res := collect.ScanAssembled(assembled)
				findings = append(findings, integrate.FromSurface(res.Findings)...)
				coverage = append(coverage, fmt.Sprintf("%s: live HTTP surface collected (%d tools)", tgt.srv.Name, res.Coverage.ToolsScanned))
				notChecked = append(notChecked, assembled.Surface.NotScanned...)
				tFindings, tNotChecked := client.ProbeTransport(ctx, tgt.srv.Name)
				findings = append(findings, integrate.FromSurface(tFindings)...)
				notChecked = append(notChecked, tNotChecked...)
				if obs, derr := client.FetchDiscovery(ctx, tgt.srv.Name); derr == nil {
					findings = append(findings, integrate.FromAuthProbe(authprobe.Check(obs).Findings)...)
				} else {
					notChecked = append(notChecked, tgt.srv.Name+": OAuth discovery: "+derr.Error())
				}
			} else {
				fmt.Fprintf(os.Stderr, "probe %s: %s\n", displayName(tgt.srv.Name), report.CleanLines(err.Error()))
			}
			cancel()
			continue
		}
		if tgt.srv.Command == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		assembled, err := probeStdio(ctx, tgt.srv)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "probe %s: %s\n", displayName(tgt.srv.Name), report.CleanLines(err.Error()))
			continue
		}
		probed++
		res := collect.ScanAssembled(assembled)
		findings = append(findings, integrate.FromSurface(res.Findings)...)
		coverage = append(coverage, fmt.Sprintf("%s: live surface collected (%d tools, %d prompts, %d resources)",
			tgt.srv.Name, res.Coverage.ToolsScanned, res.Coverage.PromptsScanned, res.Coverage.ResourcesScanned))
		notChecked = append(notChecked, assembled.Surface.NotScanned...)
	}
	if probed == 0 && len(targets) > 0 {
		fmt.Fprintln(os.Stderr, "no server could be probed")
		return 1
	}
	r := integrate.New(fs.Args(), integrate.Dedupe(findings), nil, coverage, notChecked, ci.Policy{})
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

// probeStdio starts one server with a scrubbed environment (allowlist
// plus declared literal env; ${VAR} references are never expanded, so
// a hostile config cannot name a parent secret and receive it).
func probeStdio(ctx context.Context, srv config.Server) (collect.Assembled, error) {
	cmd := exec.CommandContext(ctx, srv.Command, srv.Args...)
	cmd.Env = probeEnv(srv.Env)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return collect.Assembled{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return collect.Assembled{}, err
	}
	devnull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return collect.Assembled{}, err
	}
	defer devnull.Close()
	cmd.Stderr = devnull
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return collect.Assembled{}, err
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	client := rpcprobe.New(stdout, stdin)
	return client.Collect(ctx, srv.Name, collect.Limits{})
}

func probeEnv(declared map[string]string) []string {
	allow := []string{"PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "TZ", "TMPDIR",
		"SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA"}
	env := []string{}
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	for k, v := range declared {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") || config.IsEnvRef(v) {
			continue
		}
		env = append(env, k+"="+v)
	}
	return env
}

// cmdRegistry scans an offline registry dump file. It never fetches
// the registry and never installs or executes what the dump lists.
func cmdRegistry(args []string) int {
	fs := flag.NewFlagSet("registry", flag.ContinueOnError)
	jsonOut := fs.String("json", "", "write JSON report")
	maxAge := fs.Int("max-age-days", 365, "flag an isLatest entry not updated within this many days (0 disables)")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r registry [--json f] [--max-age-days n] <dump.json>...")
		return 1
	}
	var findings []ci.Finding
	var coverage, notChecked []string
	for _, path := range fs.Args() {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		dump, err := registry.ParseDumpFull(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, displayName(path)+":", report.CleanLines(err.Error()))
			return 1
		}
		opts := registry.Options{Now: time.Now()}
		if *maxAge <= 0 {
			opts.StaleAfter = -1
		} else {
			opts.StaleAfter = time.Duration(*maxAge) * 24 * time.Hour
		}
		res := registry.ScanDump(dump, opts)
		findings = append(findings, integrate.FromRegistry(res.Findings)...)
		coverage = append(coverage, fmt.Sprintf("%s: %d entr(ies), %d package(s), %d remote(s) scanned offline", path, res.Entries, res.Packages, res.Remotes))
		notChecked = append(notChecked, res.NotChecked...)
	}
	r := integrate.New(fs.Args(), integrate.Dedupe(findings), nil, coverage, notChecked, ci.Policy{})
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

// cmdInventory inventories servers across client configs and flags
// shadow servers. --discover reads the standard config locations;
// explicit files may also be given. Nothing is executed.
func cmdInventory(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	discover := fs.Bool("discover", false, "also read standard MCP config locations on this machine")
	allowPath := fs.String("allowlist", "", "file with one approved server name/identity per line")
	jsonOut := fs.String("json", "", "write JSON report")
	if err := fs.Parse(args); err != nil || (fs.NArg() == 0 && !*discover) {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r inventory [--discover] [--allowlist f] [--json f] [config.json...]")
		return 1
	}
	var files []*config.File
	var problems []string
	if fs.NArg() > 0 {
		loaded, code := loadFiles(fs.Args())
		if code != 0 {
			return code
		}
		files = append(files, loaded...)
	}
	if *discover {
		home, _ := os.UserHomeDir()
		cwd, _ := os.Getwd()
		found, probs := inventory.Discover(home, cwd)
		files = append(files, found...)
		problems = append(problems, probs...)
	}
	var allowlist []string
	if *allowPath != "" {
		data, err := os.ReadFile(*allowPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				allowlist = append(allowlist, line)
			}
		}
	}
	res := inventory.Scan(files, inventory.Options{Allowlist: allowlist})
	for _, rec := range res.Servers {
		state := ""
		if rec.Disabled {
			state = " (disabled)"
		}
		fmt.Printf("%s\t%s\t%s%s\n", displayName(rec.Name), displayName(rec.Identity), displayName(rec.File), state)
	}
	coverage := []string{fmt.Sprintf("%d server occurrence(s) across %d config file(s)", len(res.Servers), res.Files)}
	for _, p := range problems {
		coverage = append(coverage, "unparseable config (not inventoried): "+p)
	}
	r := integrate.New(fs.Args(), integrate.FromInventory(res.Findings), nil, coverage, res.NotChecked, ci.Policy{})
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

// cmdReplay scans a recorded streamable-HTTP response body offline.
func cmdReplay(args []string) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	contentType := fs.String("content-type", "", "recorded Content-Type (default: sniff)")
	server := fs.String("server", "(recorded)", "server name for findings")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r replay [--content-type t] [--server name] <response-body-file>")
		return 1
	}
	data, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
		return 1
	}
	res := httpprobe.Replay(httpprobe.Recorded{Server: *server, ContentType: *contentType, Body: string(data)})
	coverage := []string{fmt.Sprintf("%d message(s), %d tool(s), %d server request(s), %d notification(s) in recording",
		res.Messages, res.Tools, res.ServerRequests, res.Notifications)}
	r := integrate.New(fs.Args(), integrate.FromSurface(res.Findings), nil, coverage, res.NotChecked, ci.Policy{})
	printReport(r)
	return r.ExitCode()
}

// cmdServerCard scans offline Server Card / AI Catalog documents.
// It never fetches a card or catalog URL.
func cmdServerCard(args []string) int {
	fs := flag.NewFlagSet("server-card", flag.ContinueOnError)
	jsonOut := fs.String("json", "", "write JSON report")
	livePath := fs.String("live", "", "live initialize/discover result JSON to reconcile the card against")
	liveRemote := fs.String("live-remote", "", "endpoint actually connected to, for remote reconciliation")
	if err := fs.Parse(args); err != nil || fs.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r server-card [--json f] [--live handshake.json] [--live-remote url] <card-or-catalog.json>...")
		return 1
	}
	var live *servercard.Live
	if *livePath != "" {
		data, err := os.ReadFile(*livePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		parsed, err := servercard.ParseLive(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		parsed.RemoteURL = *liveRemote
		live = &parsed
	}
	var findings []ci.Finding
	var coverage, notChecked []string
	for _, path := range fs.Args() {
		data, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
		res, err := servercard.Scan(data)
		if err != nil {
			fmt.Fprintln(os.Stderr, displayName(path)+":", report.CleanLines(err.Error()))
			return 1
		}
		findings = append(findings, integrate.FromSurface(res.Findings)...)
		coverage = append(coverage, fmt.Sprintf("%s: %d card(s), %d remote(s) scanned offline", path, res.Cards, res.Remotes))
		notChecked = append(notChecked, res.NotChecked...)
		if live != nil {
			rec, err := servercard.Reconcile(data, *live)
			if err != nil {
				fmt.Fprintln(os.Stderr, displayName(path)+":", report.CleanLines(err.Error()))
				return 1
			}
			findings = append(findings, integrate.FromSurface(rec.Findings)...)
			coverage = append(coverage, fmt.Sprintf("%s: reconciled against live handshake identity", path))
			notChecked = append(notChecked, rec.NotChecked...)
		}
	}
	r := integrate.New(fs.Args(), integrate.Dedupe(findings), nil, coverage, notChecked, ci.Policy{})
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

// cmdSubOracle is the explicit subscription authorisation-oracle
// probe: identity A owns provisioned canary resources, identity B
// (or unauthenticated) must not receive their content or updates.
// It only ever runs on an operator-owned target with two fresh
// canaries; an ack alone never confirms a leak.
func cmdSubOracle(args []string) int {
	fs := flag.NewFlagSet("sub-oracle", flag.ContinueOnError)
	url := fs.String("url", "", "MCP endpoint URL (a target you own)")
	owned := fs.Bool("i-own-this-target", false, "confirm you own/are authorised to test this target and the canaries")
	ownerAuthEnv := fs.String("owner-auth-env", "", "env var holding identity A's Authorization header value")
	attackerAuthEnv := fs.String("attacker-auth-env", "", "env var holding identity B's Authorization header value (omit for unauthenticated B)")
	wait := fs.Duration("wait", 3*time.Second, "listen window per canary")
	verifyCleanup := fs.Bool("verify-cleanup", false, "only verify the canaries are deleted (owner can no longer read the markers)")
	jsonOut := fs.String("json", "", "write JSON result")
	var canaryFlags multiFlag
	fs.Var(&canaryFlags, "canary", "canary as uri=marker (repeat; two fresh canaries required to confirm)")
	canaryEnv := fs.String("canary-env", "", "env var holding newline-separated uri=marker canaries (keeps markers out of argv)")
	if err := fs.Parse(args); err != nil || *url == "" || !*owned {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r sub-oracle --url <url> --i-own-this-target --owner-auth-env ENV [--attacker-auth-env ENV] --canary uri=marker --canary uri2=marker2 [--wait 3s] [--verify-cleanup] [--json f]")
		return 1
	}
	rawCanaries := []string(canaryFlags)
	if *canaryEnv != "" {
		for _, line := range strings.Split(os.Getenv(*canaryEnv), "\n") {
			if strings.TrimSpace(line) != "" {
				rawCanaries = append(rawCanaries, strings.TrimSpace(line))
			}
		}
	}
	var canaries []httpprobe.Canary
	for _, raw := range rawCanaries {
		uri, marker, ok := strings.Cut(raw, "=")
		if !ok {
			fmt.Fprintln(os.Stderr, "sub-oracle: canary must be uri=marker")
			return 1
		}
		canaries = append(canaries, httpprobe.Canary{URI: uri, Marker: marker})
	}
	if !*verifyCleanup && len(canaries) < 2 {
		fmt.Fprintln(os.Stderr, "sub-oracle: two fresh canaries are required — one leaking canary is never called confirmed")
		return 1
	}
	ownerAuth := os.Getenv(*ownerAuthEnv)
	if *ownerAuthEnv == "" || ownerAuth == "" {
		fmt.Fprintln(os.Stderr, "sub-oracle: --owner-auth-env must name a set env var (identity A owns the canaries)")
		return 1
	}
	attackerAuth := ""
	if *attackerAuthEnv != "" {
		attackerAuth = os.Getenv(*attackerAuthEnv)
		if attackerAuth == "" {
			fmt.Fprintln(os.Stderr, "sub-oracle: --attacker-auth-env names an unset env var")
			return 1
		}
	}
	if attackerAuth == ownerAuth {
		fmt.Fprintln(os.Stderr, "sub-oracle: owner and attacker identities are identical; the test would prove nothing")
		return 1
	}
	if *wait <= 0 || *wait > 20*time.Second {
		fmt.Fprintln(os.Stderr, "sub-oracle: --wait must be within 1ms..20s")
		return 1
	}
	mkClient := func(auth string) (*httpprobe.Client, error) {
		headers := map[string]string{}
		if auth != "" {
			headers["Authorization"] = auth
		}
		plan := authprobe.ProbePlan{Target: *url, Authorized: true,
			Checks: []string{"subscription-authz-oracle"}, MaxRequests: 50, Timeout: *wait + 10*time.Second}
		if plan.Timeout > 30*time.Second {
			plan.Timeout = 30 * time.Second
		}
		return httpprobe.New(*url, headers, plan)
	}
	owner, err := mkClient(ownerAuth)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sub-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if *verifyCleanup {
		if err := httpprobe.VerifyCleanup(ctx, owner, canaries); err != nil {
			fmt.Println("cleanup: FAILED —", report.CleanLines(err.Error()))
			return 2
		}
		fmt.Println("cleanup: verified — owner can no longer read any canary marker")
		return 0
	}
	attacker, err := mkClient(attackerAuth)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sub-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	res, err := httpprobe.ProbeSubscriptionOracle(ctx, httpprobe.OracleConfig{
		Server: *url, Owner: owner, Attacker: attacker, Canaries: canaries, Wait: *wait})
	if err != nil {
		fmt.Fprintln(os.Stderr, "sub-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	fmt.Printf("subscription authorisation oracle: %s (cleanup: %s)\n", res.Verdict, res.CleanupState)
	for _, run := range res.Runs {
		fmt.Printf("  %s ownerRead=%v attackerRead=%v ack=%v controlAck=%v update=%v pushContent=%v %s\n",
			displayName(run.URI), run.OwnerCanRead, run.AttackerRead, run.Acked, run.ControlAcked,
			run.UpdateReceived, run.ContentInPush, report.CleanLines(run.Inconclusive))
	}
	for _, f := range res.Findings {
		fmt.Printf("  [%s] %s: %s\n", f.Severity, f.RuleID, report.CleanLines(f.Message))
	}
	for _, n := range res.Notes {
		fmt.Println("  note:", report.CleanLines(n))
	}
	if *jsonOut != "" {
		data, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*jsonOut, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	switch res.Verdict {
	case "confirmed", "unconfirmed-single-run":
		return 2
	case "inconclusive":
		return 1
	default:
		if len(res.Findings) > 0 {
			return 2
		}
		return 0
	}
}

// cmdCompletionOracle is the explicit completion authorisation-
// oracle probe: identity A owns private argument values, identity
// B (or unauthenticated) must not be offered them by
// completion/complete. Generic suggestions never confirm a leak;
// only B receiving the canary value itself does, on two fresh
// canaries.
func cmdCompletionOracle(args []string) int {
	fs := flag.NewFlagSet("completion-oracle", flag.ContinueOnError)
	url := fs.String("url", "", "MCP endpoint URL (a target you own)")
	owned := fs.Bool("i-own-this-target", false, "confirm you own/are authorised to test this target and the canaries")
	ownerAuthEnv := fs.String("owner-auth-env", "", "env var holding identity A's Authorization header value")
	attackerAuthEnv := fs.String("attacker-auth-env", "", "env var holding identity B's Authorization header value (omit for unauthenticated B)")
	refType := fs.String("ref-type", "ref/prompt", "ref/prompt or ref/resource")
	refName := fs.String("ref-name", "", "prompt name, or resource URI / URI template")
	argument := fs.String("argument", "", "argument name whose values are completed")
	verifyCleanup := fs.Bool("verify-cleanup", false, "only verify the canary values are deleted (owner no longer offered the markers)")
	jsonOut := fs.String("json", "", "write JSON result")
	var canaryFlags multiFlag
	fs.Var(&canaryFlags, "canary", "canary as marker or marker|prefix (repeat; two fresh canaries required to confirm)")
	canaryEnv := fs.String("canary-env", "", "env var holding newline-separated marker[|prefix] canaries (keeps markers out of argv)")
	var contextFlags multiFlag
	fs.Var(&contextFlags, "context", "context.arguments entry as name=value (repeat; sent for both identities)")
	if err := fs.Parse(args); err != nil || *url == "" || !*owned || *refName == "" || *argument == "" {
		fmt.Fprintln(os.Stderr, "usage: mcp-hunt3r completion-oracle --url <url> --i-own-this-target --owner-auth-env ENV [--attacker-auth-env ENV] --ref-type ref/prompt|ref/resource --ref-name NAME --argument ARG --canary marker[|prefix] --canary marker2[|prefix2] [--verify-cleanup] [--json f]")
		return 1
	}
	rawCanaries := []string(canaryFlags)
	if *canaryEnv != "" {
		for _, line := range strings.Split(os.Getenv(*canaryEnv), "\n") {
			if strings.TrimSpace(line) != "" {
				rawCanaries = append(rawCanaries, strings.TrimSpace(line))
			}
		}
	}
	contextArgs := map[string]string{}
	for _, raw := range contextFlags {
		k, v, ok := strings.Cut(raw, "=")
		if !ok || k == "" {
			fmt.Fprintln(os.Stderr, "completion-oracle: --context must be name=value")
			return 1
		}
		contextArgs[k] = v
	}
	var canaries []httpprobe.CompletionCanary
	for _, raw := range rawCanaries {
		marker, prefix, _ := strings.Cut(raw, "|")
		canaries = append(canaries, httpprobe.CompletionCanary{
			RefType: *refType, RefName: *refName, Argument: *argument,
			Marker: marker, Prefix: prefix, Context: contextArgs})
	}
	if !*verifyCleanup && len(canaries) < 2 {
		fmt.Fprintln(os.Stderr, "completion-oracle: two fresh canaries are required — one leaking canary is never called confirmed")
		return 1
	}
	ownerAuth := os.Getenv(*ownerAuthEnv)
	if *ownerAuthEnv == "" || ownerAuth == "" {
		fmt.Fprintln(os.Stderr, "completion-oracle: --owner-auth-env must name a set env var (identity A owns the canaries)")
		return 1
	}
	attackerAuth := ""
	if *attackerAuthEnv != "" {
		attackerAuth = os.Getenv(*attackerAuthEnv)
		if attackerAuth == "" {
			fmt.Fprintln(os.Stderr, "completion-oracle: --attacker-auth-env names an unset env var")
			return 1
		}
	}
	if attackerAuth == ownerAuth {
		fmt.Fprintln(os.Stderr, "completion-oracle: owner and attacker identities are identical; the test would prove nothing")
		return 1
	}
	mkClient := func(auth string) (*httpprobe.Client, error) {
		headers := map[string]string{}
		if auth != "" {
			headers["Authorization"] = auth
		}
		plan := authprobe.ProbePlan{Target: *url, Authorized: true,
			Checks: []string{"completion-authz-oracle"}, MaxRequests: 50, Timeout: 15 * time.Second}
		return httpprobe.New(*url, headers, plan)
	}
	owner, err := mkClient(ownerAuth)
	if err != nil {
		fmt.Fprintln(os.Stderr, "completion-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if *verifyCleanup {
		if err := httpprobe.VerifyCompletionCleanup(ctx, owner, canaries); err != nil {
			fmt.Println("cleanup: FAILED —", report.CleanLines(err.Error()))
			return 2
		}
		fmt.Println("cleanup: verified — owner is no longer offered any canary marker")
		return 0
	}
	attacker, err := mkClient(attackerAuth)
	if err != nil {
		fmt.Fprintln(os.Stderr, "completion-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	res, err := httpprobe.ProbeCompletionOracle(ctx, httpprobe.CompletionOracleConfig{
		Server: *url, Owner: owner, Attacker: attacker, Canaries: canaries})
	if err != nil {
		fmt.Fprintln(os.Stderr, "completion-oracle:", report.CleanLines(err.Error()))
		return 1
	}
	fmt.Printf("completion authorisation oracle: %s (cleanup: %s)\n", res.Verdict, res.CleanupState)
	for _, run := range res.Runs {
		fmt.Printf("  %s/%s ownerReceives=%v attackerPrefix=%v attackerEmpty=%v attackerError=%v genericOnly=%v partial=%v controlPartial=%v values=%d controlValues=%d %s\n",
			displayName(run.RefName), displayName(run.Argument), run.OwnerReceives,
			run.AttackerPrefix, run.AttackerEmpty, run.AttackerError, run.GenericOnly,
			run.PartialLeak, run.ControlPartial, run.AttackerValues, run.ControlValues,
			report.CleanLines(run.Inconclusive))
	}
	for _, f := range res.Findings {
		fmt.Printf("  [%s] %s: %s\n", f.Severity, f.RuleID, report.CleanLines(f.Message))
	}
	for _, n := range res.Notes {
		fmt.Println("  note:", report.CleanLines(n))
	}
	if *jsonOut != "" {
		data, _ := json.MarshalIndent(res, "", "  ")
		if err := os.WriteFile(*jsonOut, append(data, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, report.CleanLines(err.Error()))
			return 1
		}
	}
	switch res.Verdict {
	case "confirmed", "unconfirmed-single-run":
		return 2
	case "inconclusive":
		return 1
	default:
		if len(res.Findings) > 0 {
			return 2
		}
		return 0
	}
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}
