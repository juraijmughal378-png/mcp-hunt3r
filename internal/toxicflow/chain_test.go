package toxicflow

import "testing"

func TestMultiTurnExfiltrationChain(t *testing.T) {
	findings := AnalyseChains(loadSetup(t, "trifecta.json"), 4)
	var chain []string
	for _, f := range findings {
		if f.RuleID == RuleToxicFlow {
			chain = f.Chain
			if f.Severity != "critical" {
				t.Errorf("exfiltration chain should be critical, got %s", f.Severity)
			}
		}
	}
	if len(chain) != 3 {
		t.Fatalf("expected a 3-turn chain, got %v", chain)
	}
	if chain[2] != "mail/send_email" {
		t.Errorf("chain should end at the sender, got %v", chain)
	}
}

func TestChainNeedsEnoughTurns(t *testing.T) {
	// Two turns cannot carry untrusted + sensitive + send.
	findings := AnalyseChains(loadSetup(t, "trifecta.json"), 2)
	for _, f := range findings {
		if f.RuleID == RuleToxicFlow {
			t.Fatalf("2-turn bound should not reach exfiltration: %+v", f)
		}
	}
}

func TestCleanSetupHasNoChains(t *testing.T) {
	if findings := AnalyseChains(loadSetup(t, "clean.json"), 4); len(findings) != 0 {
		t.Fatalf("clean setup produced chains: %+v", findings)
	}
}

func TestUntrustedToExecuteChain(t *testing.T) {
	s := Setup{Servers: []Server{
		{Name: "web", Tools: []Tool{{Name: "fetch_page", Description: "Fetch a URL and return the web page."}}},
		{Name: "ops", Tools: []Tool{{Name: "run_shell", Description: "Execute a shell command."}}},
	}}
	findings := AnalyseChains(s, 4)
	found := false
	for _, f := range findings {
		if f.RuleID == RuleUntrustedExecute && len(f.Chain) == 2 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected 2-turn untrusted-to-execute chain, got %+v", findings)
	}
}
