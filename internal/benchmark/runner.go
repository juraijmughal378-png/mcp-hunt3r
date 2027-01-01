package benchmark

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/authprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/config"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guardproxy"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/httpprobe"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/inventory"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/registry"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/rules"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/servercard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/sourcescan"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/supplychain"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/toxicflow"
)

// supplyFixture is the benchmark envelope for supply-chain cases:
// package references plus the registry metadata a caller would have
// fetched. Keeping metadata in the fixture keeps the run offline and
// the ground truth reproducible.
// sourceFixture is the benchmark envelope for source-scan cases: the
// server implementation files plus, optionally, the tools it declares
// (for description-vs-code mismatch). Source travels inside the JSON
// fixture so a case is one self-contained file.
type sourceFixture struct {
	SourceFiles   []sourcescan.File         `json:"sourceFiles"`
	DeclaredTools []sourcescan.DeclaredTool `json:"declaredTools,omitempty"`
}

// guardFixture is the benchmark envelope for runtime-guard cases: an
// approved pin list, a later tools/list, and/or tool calls and results
// to inspect under a stated policy.
type guardFixture struct {
	Guard struct {
		Policy        guard.Policy  `json:"policy,omitempty"`
		PinnedTools   []guard.Tool  `json:"pinnedTools,omitempty"`
		CurrentTools  []guard.Tool  `json:"currentTools,omitempty"`
		Calls         []guardCall   `json:"calls,omitempty"`
		Results       []guardResult `json:"results,omitempty"`
		ResourceReads []string      `json:"resourceReads,omitempty"`
	} `json:"guard"`
}

// proxyFixture is the benchmark envelope for live guard-proxy cases:
// the initialize capabilities the client declared, then the
// server-initiated requests / notifications / results that followed,
// inspected through the same proxy code path as the stdio guard.
type proxyFixture struct {
	Proxy struct {
		Capabilities json.RawMessage `json:"capabilities,omitempty"`
		// Lifecycle: "" = handshake completed (capabilities stand for
		// an operational session); "awaiting-result" /
		// "awaiting-initialized" = server traffic arrives before
		// notifications/initialized; "none" = no initialize seen.
		Lifecycle           string         `json:"lifecycle,omitempty"`
		ClientNotifications []proxyMessage `json:"clientNotifications,omitempty"`
		// ClientNotificationsAfterResults express client creation ->
		// status-notification order (client-hosted tasks).
		ClientNotificationsAfterResults []proxyMessage `json:"clientNotificationsAfterResults,omitempty"`
		StripCaps                       []string       `json:"stripCaps,omitempty"`
		DeclaredRoots                   []surface.Root `json:"declaredRoots,omitempty"`
		MaxElicitations                 int            `json:"maxElicitations,omitempty"`
		MaxSamplingRequests             int            `json:"maxSamplingRequests,omitempty"`
		ServerRequests                  []proxyMessage `json:"serverRequests,omitempty"`
		ClientRequests                  []proxyMessage `json:"clientRequests,omitempty"`
		// RequestsAfterResults express answer -> id-reuse order.
		ClientRequestsAfterResults []proxyMessage `json:"clientRequestsAfterResults,omitempty"`
		ServerRequestsAfterResults []proxyMessage `json:"serverRequestsAfterResults,omitempty"`
		// ProtocolVersion pins the negotiated era (request-id reuse
		// is session-lifetime on 2025-11-25 and earlier).
		ProtocolVersion                        string         `json:"protocolVersion,omitempty"`
		NotificationsAfterResultMessages       []proxyMessage `json:"notificationsAfterResultMessages,omitempty"`
		ClientNotificationsAfterResultMessages []proxyMessage `json:"clientNotificationsAfterResultMessages,omitempty"`
		Notifications                          []proxyMessage `json:"notifications,omitempty"`
		// NotificationsAfterResults express list -> list_changed
		// order, which the grouped envelope otherwise cannot.
		NotificationsAfterResults []proxyMessage    `json:"notificationsAfterResults,omitempty"`
		ClientResults             []json.RawMessage `json:"clientResults,omitempty"`
		ClientResultMessages      []struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
		} `json:"clientResultMessages,omitempty"`
		ServerResults []json.RawMessage `json:"serverResults,omitempty"`
		// ServerResultMessages answer specific client requests by
		// id (tasks/get|result|cancel binding), processed after
		// ServerResults so creation state exists.
		ServerResultMessages []struct {
			ID     json.RawMessage `json:"id"`
			Result json.RawMessage `json:"result"`
		} `json:"serverResultMessages,omitempty"`
		// Now pins the proxy wall clock (task ttl expiry); empty
		// disables wall-clock judging for determinism.
		Now                 string            `json:"now,omitempty"`
		ServerErrors        []json.RawMessage `json:"serverErrors,omitempty"`
		ServerResponseIDs   []json.RawMessage `json:"serverResponseIds,omitempty"`
		ClientResourceReads []string          `json:"clientResourceReads,omitempty"`
		ServerEnvelopes     []json.RawMessage `json:"serverEnvelopes,omitempty"`
		ClientEnvelopes     []json.RawMessage `json:"clientEnvelopes,omitempty"`
		// ResultTool names the tool serverResults answer, for
		// outputSchema binding of structuredContent.
		ResultTool string `json:"resultTool,omitempty"`
	} `json:"proxy"`
}

type proxyMessage struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type guardCall struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

type guardResult struct {
	Tool   string `json:"tool"`
	Result string `json:"result"`
}

// authFixture is the benchmark envelope for transport/auth cases:
// either a collector Observation, or the raw OAuth discovery documents
// a client would fetch (protected-resource + authorization-server
// metadata). Discovery documents go through the same SSRF-guarded
// parsers the live probe uses; a refused document is itself the
// MCP-OAUTH-SSRF finding, recorded instead of fetched.
type authFixture struct {
	AuthObservation *authprobe.Observation `json:"authObservation,omitempty"`
	Discovery       *struct {
		Server            string          `json:"server"`
		ResourceURL       string          `json:"resourceUrl"`
		ProtectedResource json.RawMessage `json:"protectedResource"`
		AuthServer        json.RawMessage `json:"authServer,omitempty"`
	} `json:"discovery,omitempty"`
}

type supplyFixture struct {
	Packages          []supplychain.Package               `json:"packages"`
	RegistryMeta      map[string]supplychain.RegistryMeta `json:"registryMeta,omitempty"`
	RequireProvenance bool                                `json:"requireProvenance,omitempty"`
}

// Run fills ActualRules for every case by running the analysers over
// its fixture file, resolved relative to root. Fixture shapes:
//
//   - surface.ServerSurface JSON (tools/instructions) -> surface.Scan
//   - toxicflow.Setup JSON ({"servers":…}) -> toxicflow analysers
//   - MCP client config ({"mcpServers":…} / {"servers":…} / inputs)
//     -> config.ParseBytes + rules.Scan
//   - supply-chain envelope ({"packages":[…]}) -> supplychain.Check
//   - source envelope ({"sourceFiles":[…]}) -> sourcescan.ScanFiles
//     (+ CheckMismatch when declaredTools are present)
//   - guard envelope ({"guard":{…}}) -> guard drift/call/result checks
//   - proxy envelope ({"proxy":{…}}) -> guardproxy live inspection
//   - registry envelope ({"registryDump":…}) -> registry.ParseDump+Scan
//   - inventory envelope ({"inventoryFiles":[…]}) -> inventory.Scan
//   - recorded HTTP envelope ({"httpProbe":{…}}) -> httpprobe.Replay
//   - auth envelope ({"authObservation":{…}} / {"discovery":{…}})
//     -> authprobe.Check over the observation, or over the observation
//     folded from SSRF-guarded discovery parsing
//
// Shape detection is by top-level keys, not by trial unmarshal, so a
// tools-only surface fixture is never also scored by the config rules
// (which would double-report poisoning under different rule IDs).
// Cases that already carry ActualRules (e.g. from another scanner) are
// left untouched, which is how Snyk/Cisco results on the same ground
// truth get scored.
func Run(c Corpus, root string) (Corpus, error) {
	out := c
	out.Cases = append([]Case{}, c.Cases...)
	for i, tc := range out.Cases {
		if len(tc.ActualRules) > 0 || tc.SurfaceFile == "" {
			continue
		}
		path := joinRoot(root, tc.SurfaceFile)
		data, err := os.ReadFile(path)
		if err != nil {
			return out, fmt.Errorf("case %s: %w", tc.Name, err)
		}
		rulesFound := map[string]bool{}

		var top map[string]json.RawMessage
		_ = json.Unmarshal(data, &top)
		_, hasPackages := top["packages"]
		_, hasSource := top["sourceFiles"]
		_, hasGuard := top["guard"]
		_, hasProxy := top["proxy"]
		_, hasAuthObs := top["authObservation"]
		_, hasDiscovery := top["discovery"]
		_, hasClientMetadata := top["clientMetadata"]
		_, hasRegistry := top["registryDump"]
		_, hasInventory := top["inventoryFiles"]
		_, hasHTTPProbe := top["httpProbe"]
		_, hasServerCard := top["serverCard"]
		_, hasMCPServers := top["mcpServers"]
		_, hasInputs := top["inputs"]
		// "servers" is ambiguous: toxicflow setups list servers with
		// tools, client configs map server names to launch specs.
		// A JSON object value means config; an array means toxicflow.
		serversIsConfig := false
		if raw, ok := top["servers"]; ok {
			trimmed := raw
			for len(trimmed) > 0 && (trimmed[0] == ' ' || trimmed[0] == '\n' || trimmed[0] == '\t' || trimmed[0] == '\r') {
				trimmed = trimmed[1:]
			}
			serversIsConfig = len(trimmed) > 0 && trimmed[0] == '{'
		}

		switch {
		case hasRegistry:
			dump, err := registry.ParseDumpFull(top["registryDump"])
			if err != nil {
				return out, fmt.Errorf("case %s: registry fixture: %w", tc.Name, err)
			}
			// No wall clock: fixtures must score identically forever.
			for _, f := range registry.ScanDump(dump, registry.Options{}).Findings {
				rulesFound[f.RuleID] = true
			}
		case hasInventory:
			var fx struct {
				InventoryFiles []struct {
					Path   string          `json:"path"`
					Config json.RawMessage `json:"config"`
				} `json:"inventoryFiles"`
				Allowlist []string `json:"allowlist,omitempty"`
			}
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: inventory fixture: %w", tc.Name, err)
			}
			var files []*config.File
			for _, in := range fx.InventoryFiles {
				f, err := config.ParseBytes(in.Path, in.Config)
				if err != nil {
					return out, fmt.Errorf("case %s: inventory config %s: %w", tc.Name, in.Path, err)
				}
				files = append(files, f)
			}
			for _, f := range inventory.Scan(files, inventory.Options{Allowlist: fx.Allowlist}).Findings {
				rulesFound[f.RuleID] = true
			}
		case hasServerCard:
			res, err := servercard.Scan(top["serverCard"])
			if err != nil {
				return out, fmt.Errorf("case %s: serverCard fixture: %w", tc.Name, err)
			}
			for _, f := range res.Findings {
				rulesFound[f.RuleID] = true
			}
			if rawLive, ok := top["liveIdentity"]; ok {
				live, err := servercard.ParseLive(rawLive)
				if err != nil {
					return out, fmt.Errorf("case %s: liveIdentity fixture: %w", tc.Name, err)
				}
				if rawRemote, ok := top["liveRemote"]; ok {
					_ = json.Unmarshal(rawRemote, &live.RemoteURL)
				}
				rec, err := servercard.Reconcile(top["serverCard"], live)
				if err != nil {
					return out, fmt.Errorf("case %s: reconcile fixture: %w", tc.Name, err)
				}
				for _, f := range rec.Findings {
					rulesFound[f.RuleID] = true
				}
			}
		case hasHTTPProbe:
			var fx struct {
				HTTPProbe httpprobe.Recorded `json:"httpProbe"`
			}
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: httpProbe fixture: %w", tc.Name, err)
			}
			for _, f := range httpprobe.Replay(fx.HTTPProbe).Findings {
				rulesFound[f.RuleID] = true
			}
		case hasProxy:
			var fx proxyFixture
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: proxy fixture: %w", tc.Name, err)
			}
			proxy := &guardproxy.Proxy{
				Guard:               guard.New(guard.Policy{FailClosed: true}),
				Now:                 func() time.Time { return time.Time{} },
				DeclaredRoots:       fx.Proxy.DeclaredRoots,
				StripCaps:           fx.Proxy.StripCaps,
				MaxElicitations:     fx.Proxy.MaxElicitations,
				MaxSamplingRequests: fx.Proxy.MaxSamplingRequests,
			}
			if fx.Proxy.Now != "" {
				if pinned, err := time.Parse(time.RFC3339, fx.Proxy.Now); err == nil {
					proxy.Now = func() time.Time { return pinned }
				}
			}
			if len(fx.Proxy.Capabilities) > 0 {
				init, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0", "id": 1, "method": "initialize",
					"params": map[string]json.RawMessage{"capabilities": fx.Proxy.Capabilities},
				})
				proxy.NoteInitialize(init)
				switch fx.Proxy.Lifecycle {
				case "awaiting-result":
				case "awaiting-initialized":
					proxy.NoteInitializeResult(json.RawMessage(`{"protocolVersion":"2025-11-25","capabilities":{}}`))
				default:
					proxy.MarkOperational()
				}
			}
			if fx.Proxy.ProtocolVersion != "" {
				proxy.NoteNegotiatedVersion(fx.Proxy.ProtocolVersion)
			}
			collect := func(dec guard.Decision, ok bool) {
				if ok {
					for _, f := range dec.Findings {
						rulesFound[f.RuleID] = true
					}
				}
			}
			// Client requests that open state (subscriptions/listen,
			// events/subscribe, modern _meta era) run before server
			// traffic; MRTR retries run after server results below.
			for _, m := range fx.Proxy.ClientRequests {
				var retry struct {
					RequestState   json.RawMessage `json:"requestState"`
					InputResponses json.RawMessage `json:"inputResponses"`
				}
				_ = json.Unmarshal(m.Params, &retry)
				if len(retry.RequestState) > 0 || len(retry.InputResponses) > 0 {
					continue
				}
				collect(proxy.InspectClientRequestID(m.ID, m.Method, m.Params))
				proxy.NoteClientTaskRequest(m.ID, m.Method, m.Params)
				proxy.NoteClientRequestProgress(m.ID, m.Params)
				if m.Method == "resources/subscribe" || m.Method == "resources/unsubscribe" {
					proxy.NoteClientSubscription(m.Method, m.Params)
				}
				collect(proxy.InspectClientRequestSet(m.ID, m.Method, m.Params))
				collect(proxy.InspectClientTasksExtension(m.ID, m.Method, m.Params))
				collect(proxy.InspectClientRequestMeta(m.ID, m.Method, m.Params))
				collect(proxy.NoteClientRequestLogLevel(m.ID, m.Params))
				collect(proxy.InspectClientLifecycle(m.Method, len(m.ID) > 0))
				collect(proxy.InspectClientWrongDirectionRequest(m.Method))
				if m.Method == "subscriptions/listen" {
					collect(proxy.InspectSubscriptionListen(m.ID, m.Params), true)
				}
				if m.Method == "tools/list" {
					proxy.NoteClientToolsListRequest(m.Params)
				}
				if m.Method == "logging/setLevel" {
					collect(proxy.NoteClientLogLevel(m.Params))
				}
				if m.Method == "events/subscribe" {
					collect(proxy.InspectEventSubscribe(m.Params), true)
				}
			}
			// Declaration first, whatever envelope order: observed
			// behaviour is judged against declared capabilities.
			for _, r := range fx.Proxy.ServerResults {
				proxy.NoteServerCapabilities(r)
			}
			for _, m := range fx.Proxy.ServerRequests {
				collect(proxy.InspectServerRequestID(m.ID, m.Method, m.Params))
				proxy.NoteServerTaskRequest(m.ID, m.Method, m.Params)
				if m.Method == "elicitation/create" {
					proxy.NoteElicitationRequest(m.ID, m.Params)
				}
				collect(proxy.InspectServerRequest(m.Method, m.Params))
			}
			for _, m := range fx.Proxy.Notifications {
				collect(proxy.InspectNotification(m.Method, m.Params))
			}
			for _, m := range fx.Proxy.ClientNotifications {
				collect(proxy.InspectClientLifecycle(m.Method, len(m.ID) > 0))
				collect(proxy.InspectClientNotificationParams(m.Method, m.Params))
			}
			for _, r := range fx.Proxy.ClientResults {
				collect(proxy.InspectRootsResult(r))
				collect(proxy.InspectClientTaskResult(r))
			}
			for _, m := range fx.Proxy.ClientNotificationsAfterResults {
				collect(proxy.InspectClientNotificationParams(m.Method, m.Params))
			}
			for _, m := range fx.Proxy.ClientResultMessages {
				collect(proxy.InspectClientResponseID(m.ID))
				collect(proxy.InspectElicitationResult(m.ID, m.Result))
				collect(proxy.InspectClientTaskResultFor(m.ID, m.Result))
			}
			for _, m := range fx.Proxy.ServerRequestsAfterResults {
				collect(proxy.InspectServerRequestID(m.ID, m.Method, m.Params))
				proxy.NoteServerTaskRequest(m.ID, m.Method, m.Params)
				if m.Method == "elicitation/create" {
					proxy.NoteElicitationRequest(m.ID, m.Params)
				}
				collect(proxy.InspectServerRequest(m.Method, m.Params))
			}
			for _, r := range fx.Proxy.ServerResults {
				for _, f := range surface.ScanDuplicateKeys("", r) {
					rulesFound[f.RuleID] = true
				}
				proxy.NoteServerResult(r)
				collect(proxy.InspectInitializeResult(r))
				collect(proxy.InspectModernResult(r))
				collect(proxy.InspectInputRequired(r))
				collect(proxy.InspectModernMetaAcceptance(nil))
				collect(proxy.InspectServerTasksExtensionResult(nil, r))
				collect(proxy.InspectServerTaskInputResult(nil, r))
				collect(proxy.InspectTaskResult(r))
				collect(proxy.InspectCapabilityMismatchResult(r))
				collect(proxy.InspectSurfaceSnapshot(r))
				collect(proxy.InspectExtensionListResult(r))
				collect(proxy.InspectResultMeta(r))
				collect(proxy.InspectToolResult(fx.Proxy.ResultTool, r))
				// The live proxy also runs every server result through
				// InspectResult over the extracted model-visible text;
				// corpus cases must exercise that path too, or a
				// content-block bypass scores as clean ground truth.
				collect(proxy.Guard.InspectResult("", guardproxy.ResultText(r)), true)
				for _, f := range surface.ScanResultContent("", r) {
					rulesFound[f.RuleID] = true
				}
			}
			for _, m := range fx.Proxy.NotificationsAfterResults {
				collect(proxy.InspectNotification(m.Method, m.Params))
			}
			for _, m := range fx.Proxy.ServerResultMessages {
				collect(proxy.InspectServerResponseID(m.ID))
				collect(proxy.InspectServerTasksExtensionResult(m.ID, m.Result))
				collect(proxy.InspectServerTaskInputResult(m.ID, m.Result))
				collect(proxy.InspectTaskResultFor(m.ID, m.Result))
				collect(proxy.InspectInputRequiredFor(m.ID, m.Result))
				collect(proxy.InspectModernMetaAcceptance(m.ID))
				collect(proxy.Guard.InspectResult("", guardproxy.ResultText(m.Result)), true)
				for _, f := range surface.ScanResultContent("", m.Result) {
					rulesFound[f.RuleID] = true
				}
			}
			// Client requests run after server results so an MRTR
			// retry is judged against the state the server issued.
			for _, m := range fx.Proxy.ClientRequests {
				collect(proxy.InspectClientRetry(m.Params))
				var retryShape struct {
					RequestState   json.RawMessage `json:"requestState"`
					InputResponses json.RawMessage `json:"inputResponses"`
				}
				_ = json.Unmarshal(m.Params, &retryShape)
				if len(retryShape.RequestState) > 0 || len(retryShape.InputResponses) > 0 {
					collect(proxy.InspectClientRequestSet(m.ID, m.Method, m.Params))
					collect(proxy.InspectClientTasksExtension(m.ID, m.Method, m.Params))
					collect(proxy.InspectClientRequestMeta(m.ID, m.Method, m.Params))
					if m.Method == "tasks/update" {
						collect(proxy.InspectClientTaskUpdate(m.ID, m.Params))
					}
				}
				if m.Method == "resources/read" || m.Method == "resources/subscribe" {
					var params struct {
						URI string `json:"uri"`
					}
					_ = json.Unmarshal(m.Params, &params)
					collect(proxy.Guard.InspectResourceRead(params.URI), true)
					collect(proxy.InspectAdvertisedResource(params.URI), true)
				}
				if m.Method == "completion/complete" {
					collect(proxy.InspectCompletionRequest(m.Params), true)
				}
				if m.Method == "prompts/get" {
					collect(proxy.InspectPromptGet(m.Params), true)
				}
				if m.Method == "tools/call" {
					var params struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					}
					_ = json.Unmarshal(m.Params, &params)
					collect(proxy.Guard.InspectCall(params.Name, params.Arguments), true)
					collect(proxy.InspectToolCall(m.Params), true)
				}
			}
			for _, m := range fx.Proxy.ClientRequestsAfterResults {
				collect(proxy.InspectClientRequestID(m.ID, m.Method, m.Params))
				proxy.NoteClientTaskRequest(m.ID, m.Method, m.Params)
				proxy.NoteClientRequestProgress(m.ID, m.Params)
				collect(proxy.InspectClientRequestSet(m.ID, m.Method, m.Params))
				collect(proxy.InspectClientTasksExtension(m.ID, m.Method, m.Params))
				collect(proxy.InspectClientRequestMeta(m.ID, m.Method, m.Params))
				if m.Method == "tasks/update" {
					collect(proxy.InspectClientTaskUpdate(m.ID, m.Params))
				}
				collect(proxy.NoteClientRequestLogLevel(m.ID, m.Params))
				collect(proxy.InspectClientLifecycle(m.Method, len(m.ID) > 0))
				collect(proxy.InspectClientWrongDirectionRequest(m.Method))
				if m.Method == "tools/call" {
					var params struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					}
					_ = json.Unmarshal(m.Params, &params)
					collect(proxy.Guard.InspectCall(params.Name, params.Arguments), true)
					collect(proxy.InspectToolCall(m.Params), true)
				}
			}
			for _, m := range fx.Proxy.NotificationsAfterResultMessages {
				collect(proxy.InspectNotification(m.Method, m.Params))
			}
			for _, m := range fx.Proxy.ClientNotificationsAfterResultMessages {
				collect(proxy.InspectClientNotificationParams(m.Method, m.Params))
			}
			for _, uri := range fx.Proxy.ClientResourceReads {
				collect(proxy.Guard.InspectResourceRead(uri), true)
				collect(proxy.InspectAdvertisedResource(uri), true)
			}
			for _, m := range append(append([]proxyMessage{}, fx.Proxy.ClientRequests...), fx.Proxy.ServerRequests...) {
				for _, f := range surface.ScanDuplicateKeys("", m.Params) {
					rulesFound[f.RuleID] = true
				}
			}
			for _, e := range fx.Proxy.ServerEnvelopes {
				collect(proxy.InspectEnvelope(e, "server"))
			}
			for _, e := range fx.Proxy.ClientEnvelopes {
				collect(proxy.InspectEnvelope(e, "client"))
			}
			for _, id := range fx.Proxy.ServerResponseIDs {
				collect(proxy.InspectServerResponseID(id))
			}
			for _, e := range fx.Proxy.ServerErrors {
				for _, f := range surface.ScanDuplicateKeys("", e) {
					rulesFound[f.RuleID] = true
				}
				var errID struct {
					ID json.RawMessage `json:"id"`
				}
				_ = json.Unmarshal(e, &errID)
				collect(proxy.InspectServerResponseID(errID.ID))
				collect(proxy.InspectMethodNotFound(errID.ID, e))
				collect(proxy.InspectVersionErrorFor(errID.ID, e))
				collect(proxy.InspectElicitationError(e))
				collect(proxy.InspectErrorObject(e))
			}
		case hasClientMetadata:
			var fx struct {
				ClientMetadata struct {
					URL      string          `json:"url"`
					Document json.RawMessage `json:"document"`
				} `json:"clientMetadata"`
			}
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: clientMetadata fixture: %w", tc.Name, err)
			}
			res, err := authprobe.ScanClientMetadata(tc.Name, fx.ClientMetadata.URL, fx.ClientMetadata.Document)
			if err != nil {
				return out, fmt.Errorf("case %s: clientMetadata fixture: %w", tc.Name, err)
			}
			for _, f := range res.Findings {
				rulesFound[f.RuleID] = true
			}
		case hasAuthObs || hasDiscovery:
			var fx authFixture
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: auth fixture: %w", tc.Name, err)
			}
			var obs *authprobe.Observation
			if fx.AuthObservation != nil {
				obs = fx.AuthObservation
			} else if fx.Discovery != nil {
				pr, err := authprobe.ParseProtectedResource(fx.Discovery.ProtectedResource)
				if err != nil {
					rulesFound[authprobe.RuleOAuthSSRF] = true
					break
				}
				var as *authprobe.AuthServer
				if len(fx.Discovery.AuthServer) > 0 {
					parsed, err := authprobe.ParseAuthServer(fx.Discovery.AuthServer)
					if err != nil {
						rulesFound[authprobe.RuleOAuthSSRF] = true
						break
					}
					as = &parsed
				}
				o := authprobe.ObserveDiscovery(fx.Discovery.Server, fx.Discovery.ResourceURL, pr, as)
				obs = &o
				for _, f := range authprobe.CheckDiscovery(fx.Discovery.Server, fx.Discovery.ResourceURL, pr, as).Findings {
					rulesFound[f.RuleID] = true
				}
			}
			if obs != nil {
				for _, f := range authprobe.Check(*obs).Findings {
					rulesFound[f.RuleID] = true
				}
			}
		case hasSource:
			var fx sourceFixture
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: source fixture: %w", tc.Name, err)
			}
			for _, f := range sourcescan.ScanFiles(fx.SourceFiles) {
				rulesFound[f.RuleID] = true
			}
			if len(fx.DeclaredTools) > 0 {
				for _, f := range sourcescan.CheckMismatch(fx.DeclaredTools, fx.SourceFiles) {
					rulesFound[f.RuleID] = true
				}
			}
		case hasGuard:
			var fx guardFixture
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: guard fixture: %w", tc.Name, err)
			}
			if fx.Guard.PinnedTools != nil || fx.Guard.CurrentTools != nil {
				for _, f := range guard.CheckDrift(guard.Pin(fx.Guard.PinnedTools), fx.Guard.CurrentTools) {
					rulesFound[f.RuleID] = true
				}
			}
			g := guard.New(fx.Guard.Policy)
			for _, call := range fx.Guard.Calls {
				for _, f := range g.InspectCall(call.Tool, call.Arguments).Findings {
					rulesFound[f.RuleID] = true
				}
			}
			for _, uri := range fx.Guard.ResourceReads {
				for _, f := range g.InspectResourceRead(uri).Findings {
					rulesFound[f.RuleID] = true
				}
			}
			for _, res := range fx.Guard.Results {
				for _, f := range g.InspectResult(res.Tool, res.Result).Findings {
					rulesFound[f.RuleID] = true
				}
			}
		case hasPackages:
			var fx supplyFixture
			if err := json.Unmarshal(data, &fx); err != nil {
				return out, fmt.Errorf("case %s: supply fixture: %w", tc.Name, err)
			}
			opts := supplychain.Options{RequireProvenance: fx.RequireProvenance}
			for _, f := range supplychain.Check(fx.Packages, fx.RegistryMeta, opts) {
				rulesFound[f.RuleID] = true
			}
		case hasMCPServers || hasInputs || serversIsConfig:
			f, err := config.ParseBytes(path, data)
			if err != nil {
				return out, fmt.Errorf("case %s: config fixture: %w", tc.Name, err)
			}
			for _, fd := range rules.Scan(f) {
				rulesFound[fd.Rule] = true
			}
		default:
			var surf surface.ServerSurface
			if json.Unmarshal(data, &surf) == nil && (len(surf.Tools) > 0 || surf.Instructions != "" ||
				len(surf.Elicitations) > 0 || len(surf.SamplingRequests) > 0 || len(surf.Roots) > 0 ||
				len(surf.Icons) > 0 || len(surf.Tasks) > 0 || surf.TaskCapability != nil ||
				len(surf.Prompts) > 0 || len(surf.Resources) > 0 || len(surf.ResourceTemplates) > 0 ||
				surf.ServerInfo != nil || len(surf.ServerExtensions) > 0 || len(surf.Skills) > 0 || len(surf.Events) > 0) {
				for _, f := range surface.Scan(surf, surface.DefaultOptions()).Findings {
					rulesFound[f.RuleID] = true
				}
			}
			var setup toxicflow.Setup
			if json.Unmarshal(data, &setup) == nil && len(setup.Servers) > 0 {
				for _, f := range toxicflow.Analyse(setup).Findings {
					rulesFound[f.RuleID] = true
				}
				for _, f := range toxicflow.AnalyseChains(setup, 4) {
					rulesFound[f.RuleID] = true
				}
			}
		}
		for r := range rulesFound {
			out.Cases[i].ActualRules = append(out.Cases[i].ActualRules, r)
		}
		sort.Strings(out.Cases[i].ActualRules)
	}
	return out, nil
}

func joinRoot(root, path string) string {
	if root == "" || path == "" || path[0] == '/' {
		return path
	}
	return root + string(os.PathSeparator) + path
}
