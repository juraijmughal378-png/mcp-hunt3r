// Package guardproxy wires the guard core into a stdio JSON-RPC
// stream: client requests pass through InspectCall, server results
// through InspectResult, and blocked messages are replaced with a
// JSON-RPC error instead of being forwarded. Lines are size-capped so
// a hostile peer cannot exhaust memory. Pins and the audit log persist
// to disk as JSON/JSONL; audit entries never contain payloads.
package guardproxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/mcp-hunt3r/internal/guard"
	"github.com/juraijmughal378-png/mcp-hunt3r/internal/surface"
)

// MaxLineBytes caps one JSON-RPC line in either direction.
const MaxLineBytes = 4 << 20

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   json.RawMessage `json:"error,omitempty"`
}

// Proxy inspects one direction at a time. ToolForResult maps a
// response id back to the tool that was called; the caller tracks it.
type Proxy struct {
	Guard *guard.Guard
	// Pins, when set, is the approved tool inventory. A tools/list
	// result that drifts from it (changed/added/removed) is a
	// rug-pull signal: reported via OnDrift and, when the guard
	// policy is fail-closed, blocked from reaching the client.
	Pins    guard.PinSet
	OnDrift func([]guard.Finding)
	// DeclaredRoots is the operator-declared filesystem scope; a roots
	// result outside it is blocked. Empty means only intrinsically
	// dangerous roots (credential dirs, home, remote shares) block.
	DeclaredRoots []surface.Root
	// StripCaps names client capabilities (sampling, elicitation,
	// roots) removed from initialize before the server sees them.
	StripCaps []string
	// Per-session caps on server-initiated requests; 0 = unlimited.
	MaxElicitations     int
	MaxSamplingRequests int
	// MaxLogMessages caps notifications/message per session
	// (0 = default 200); severe levels (critical/alert/emergency)
	// get a much smaller allowance inside the same budget.
	MaxLogMessages int
	// OnClientCap, when set, receives findings for every inspected
	// server-initiated request (allowed or blocked).
	OnClientCap func(method string, findings []guard.Finding)
	// Now supplies the wall clock for task ttl-expiry judging;
	// nil means time.Now, a zero return disables wall-clock
	// judging (deterministic benchmark fixtures).
	Now func() time.Time

	mu           sync.Mutex
	caps         ClientCaps
	elicitations int
	samplings    int
	logMessages  int
	logSevere    int
	// Notification integrity state (progress/list_changed/updated).
	progressActive       map[string]bool
	progressStates       map[string]*progressState
	progressDup          map[string]bool
	progressCounts       map[string]int
	progressTaskTokens   map[string]string
	progressOverflow     bool
	listChangedCount     int
	resourceUpdatedCount int
	// Advertised resource inventory learned from resources/list and
	// resources/templates/list results, for unadvertised-read checks.
	mrtrState           string
	mrtrKeys            []string
	mrtrRounds          int
	serverInfo          *surface.ServerInfo
	advertisedResources map[string]bool
	subscribedResources map[string]bool
	subscriptionSeen    bool
	rootsSeen           bool
	lastRootsKey        string
	rootsChangeNotified bool
	advertisedTemplates []string
	// Advertised prompts (name -> declared argument names) from
	// prompts/list results, for completion ref binding.
	// Advertised tools (name -> inputSchema) from a fresh complete
	// tools/list, for tools/call binding (toolcall.go).
	advertisedTools          map[string]toolSchemas
	pendingTools             map[string]toolSchemas
	toolsComplete            bool
	toolsOverflow            bool
	advertisedPrompts        map[string][]string
	advertisedPromptRequired map[string][]string
	promptsOverflow          bool
	templatesOverflow        bool
	resourcesOverflow        bool
	// subscriptions/listen filters by listen-request id, declared
	// server capabilities, discover versions and era signals.
	clientIDs        map[string]string
	serverIDs        map[string]bool
	subs             map[string]*subState
	subOverflow      bool
	serverCaps       map[string]bool
	serverCapsSeen   bool
	discoverVersions []string
	modernSeen       bool
	wireModern       bool // modern era established by a client request _meta on the wire
	legacySeen       bool
	logUnsolicited   int // modern logs dropped with no permitting request
	// Complete-list snapshots + announced-change flags, for
	// silent surface-change judgement.
	listSnapshots map[string]map[string]string
	listNotified  map[string]bool
	logLevelSet   string
	// Initialize handshake phase (lifecycle.go).
	initPhase int
	// Answered response ids per direction (responseid.go).
	answeredClientIDs map[string]bool
	// URL/form elicitation ids issued, for completion judging.
	elicitationIDs     map[string]string
	elicitationSchemas map[string]json.RawMessage
	answeredServerIDs  map[string]bool
	idsReset           bool
	// Request-ID lifecycle memory (requestid.go).
	clientReqs        map[string]*requestRecord
	serverReqs        map[string]*requestRecord
	progressOwners    map[string]progressOwner
	negotiatedVersion string
	sessionStartSeen  bool
	requestIDsReset   bool
	dupDropKey        string
	dupDropDir        string
	// Task lifecycle memory (tasklifecycle.go).
	taskStates          map[string]*taskState
	pendingTaskRequests map[string]pendingTaskRequest
	taskOverflow        bool
	// Client-hosted task namespace (clienttasks.go): separate
	// lifecycle map, server->client pending bindings, augmented-
	// request tracking and unknown-id probe counting.
	clientTaskStates          map[string]*taskState
	pendingServerTaskRequests map[string]pendingTaskRequest
	pendingAugmentedRequests  map[string]bool
	clientTaskOverflow        bool
	serverUnknownTaskIDs      map[string]bool
	listenTaskIDs             map[string]bool
	taskSalt                  []byte
	taskSaltOnce              sync.Once
}

// ForwardClient reads client->server lines from in, writes allowed
// lines to out, and answers blocked tools/call requests on reply.
// initialize capabilities are recorded (and optionally stripped), and
// a roots result outside the declared scope is replaced with an error
// to the server instead of leaking the paths. It returns the number
// of blocked messages.
func (p *Proxy) ForwardClient(in io.Reader, out, reply io.Writer) (int, error) {
	blocked := 0
	handle := func(line []byte) error {
		if isBatch(line) {
			// JSON-RPC batching was removed from MCP; a batch frame is
			// protocol abuse that can smuggle an uninspected call.
			if p.Guard.Policy.FailClosed {
				blocked++
				return writeError(reply, nil, "blocked by mcp-hunt3r guard: JSON-RPC batch frames are not part of MCP")
			}
			return writeLine(out, line)
		}
		var msg rpcMessage
		if json.Unmarshal(line, &msg) != nil && p.Guard.Policy.FailClosed {
			blocked++
			return writeError(reply, nil, "blocked by mcp-hunt3r guard: unparseable client message (fail-closed)")
		}
		if dec, ok := p.InspectDuplicateKeys(line); ok {
			p.reportClientCap("duplicate keys (client)", dec.Findings)
			if !dec.Allow {
				blocked++
				// The id itself may be the duplicated key; answer
				// with null rather than guessing which id is real.
				return writeError(reply, nil, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
		}
		if dec, ok := p.InspectEnvelope(line, "client"); ok {
			p.reportClientCap("envelope (client)", dec.Findings)
			if !dec.Allow {
				blocked++
				return writeError(reply, nil, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
		}
		if json.Unmarshal(line, &msg) == nil {
			if msg.Method != "" && len(msg.ID) > 0 {
				if dec, ok := p.InspectClientRequestID(msg.ID, msg.Method, msg.Params); ok {
					p.reportClientCap("request id (client)", dec.Findings)
					if !dec.Allow {
						blocked++
						// Drop without answering: an error carrying
						// this id would bind to the first, still
						// in-flight request.
						return nil
					}
				}
				p.NoteClientTaskRequest(msg.ID, msg.Method, msg.Params)
				p.NoteClientRequestProgress(msg.ID, msg.Params)
				// Request-set era judging runs before _meta
				// inspection records this request's own era
				// declaration. Medium = report, never block.
				if dec, ok := p.InspectClientRequestSet(msg.ID, msg.Method, msg.Params); ok {
					p.reportClientCap("client request set", dec.Findings)
				}
				if dec, ok := p.InspectClientTasksExtension(msg.ID, msg.Method, msg.Params); ok {
					p.reportClientCap("client tasks extension", dec.Findings)
				}
				if dec, ok := p.InspectClientRequestMeta(msg.ID, msg.Method, msg.Params); ok {
					p.reportClientCap("modern _meta (client)", dec.Findings)
				}
				if msg.Method == "tasks/update" {
					if dec, ok := p.InspectClientTaskUpdate(msg.ID, msg.Params); ok {
						p.reportClientCap("client task update", dec.Findings)
					}
				}
				line = p.StripModernMetaCaps(line)
				if dec, ok := p.NoteClientRequestLogLevel(msg.ID, msg.Params); ok {
					p.reportClientCap("logLevel (client)", dec.Findings)
				}
			}
			if msg.Method != "" && len(msg.ID) == 0 {
				if dec, ok := p.InspectClientNotificationParams(msg.Method, msg.Params); ok {
					p.reportClientCap("wrong-direction (client)", dec.Findings)
					if !dec.Allow {
						blocked++
						return nil
					}
				}
			}
			// MRTR retry integrity is additive: a retry is usually a
			// repeated tools/call and must still pass InspectCall below.
			if msg.Method != "" {
				if dec, ok := p.InspectClientRetry(msg.Params); ok && !dec.Allow {
					blocked++
					p.reportClientCap("mrtr retry", dec.Findings)
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if msg.Method != "" && len(msg.ID) > 0 {
				if dec, ok := p.InspectClientWrongDirectionRequest(msg.Method); ok {
					p.reportClientCap("wrong-direction (client request)", dec.Findings)
					if !dec.Allow {
						blocked++
						return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
					}
				}
			}
			if msg.Method != "" {
				if dec, ok := p.InspectClientLifecycle(msg.Method, len(msg.ID) > 0); ok {
					p.reportClientCap("lifecycle (client)", dec.Findings)
					if !dec.Allow {
						blocked++
						if len(msg.ID) > 0 {
							return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
						}
						return nil
					}
				}
			}
			switch {
			case msg.Method == "initialize":
				line = p.NoteInitialize(line)
			case msg.Method == "tools/call":
				var params struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				}
				_ = json.Unmarshal(msg.Params, &params)
				// Secret/flag argument checks always run; binding
				// to the advertised inventory/schema is additive.
				dec := p.Guard.InspectCall(params.Name, params.Arguments)
				bind := p.InspectToolCall(msg.Params)
				if len(bind.Findings) > 0 {
					p.reportClientCap("tools/call", bind.Findings)
				}
				if !dec.Allow || !bind.Allow {
					blocked++
					reason := dec.Reason
					if dec.Allow {
						reason = bind.Reason
					}
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+reason)
				}
			case msg.Method == "tools/list":
				p.NoteClientToolsListRequest(msg.Params)
			case msg.Method == "logging/setLevel":
				if dec, ok := p.NoteClientLogLevel(msg.Params); ok {
					p.reportClientCap("logging/setLevel", dec.Findings)
				}
			case msg.Method == "subscriptions/listen":
				dec := p.InspectSubscriptionListen(msg.ID, msg.Params)
				if !dec.Allow {
					blocked++
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			case msg.Method == "events/subscribe":
				dec := p.InspectEventSubscribe(msg.Params)
				if !dec.Allow {
					blocked++
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			case msg.Method == "resources/read" || msg.Method == "resources/subscribe":
				var params struct {
					URI string `json:"uri"`
				}
				_ = json.Unmarshal(msg.Params, &params)
				// Subscribe gets the same boundary as read: subscribing
				// to an unadvertised/metadata URI is the same steering,
				// plus a standing update channel to it.
				dec := p.Guard.InspectResourceRead(params.URI)
				if dec.Allow {
					dec = p.InspectAdvertisedResource(params.URI)
				}
				if !dec.Allow {
					blocked++
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
				if msg.Method == "resources/subscribe" {
					p.NoteClientSubscription(msg.Method, msg.Params)
				}
			case msg.Method == "prompts/get":
				dec := p.InspectPromptGet(msg.Params)
				if len(dec.Findings) > 0 {
					p.reportClientCap("prompts/get", dec.Findings)
				}
				if !dec.Allow {
					blocked++
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			case msg.Method == "completion/complete":
				dec := p.InspectCompletionRequest(msg.Params)
				if len(dec.Findings) > 0 {
					p.reportClientCap("completion/complete", dec.Findings)
				}
				if !dec.Allow {
					blocked++
					return writeError(reply, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			case msg.Method == "resources/unsubscribe":
				p.NoteClientSubscription(msg.Method, msg.Params)
			case (len(msg.Result) > 0 || len(msg.Error) > 0) && len(msg.ID) > 0 && msg.Method == "":
				if dec, ok := p.InspectClientResponseID(msg.ID); ok {
					p.reportClientCap("response id (client)", dec.Findings)
					if !dec.Allow {
						blocked++
						return nil // duplicate/unsolicited answer: drop
					}
				}
				if dec, ok := p.InspectElicitationResult(msg.ID, msg.Result); ok {
					p.reportClientCap("elicitation result", dec.Findings)
				}
				if len(msg.Error) > 0 {
					p.InspectClientTaskError(msg.ID, msg.Error)
				}
				if dec, ok := p.InspectClientTaskResultFor(msg.ID, msg.Result); ok {
					p.reportClientCap("client task result", dec.Findings)
					if !dec.Allow {
						blocked++
						return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
					}
				}
				if dec, ok := p.InspectRootsResult(msg.Result); ok && !dec.Allow {
					blocked++
					p.reportClientCap("roots/list result", dec.Findings)
					// The server asked; answer it with an empty root set
					// rather than the out-of-scope paths.
					return writeResult(out, msg.ID, map[string]any{"roots": []any{}})
				}
			}
		}
		return writeLine(out, line)
	}
	err := scanLines(in, func(line []byte) error {
		before := blocked
		err := handle(line)
		if blocked > before {
			// A request the guard itself answered/refused is
			// answered, not in flight — unless it was a duplicate
			// in-flight id dropped without an answer, where the
			// original request still owns the id.
			var msg rpcMessage
			if json.Unmarshal(line, &msg) == nil && msg.Method != "" && len(msg.ID) > 0 && !p.duplicateIDDropped(msg.ID, "client") {
				p.MarkClientRequestAnswered(msg.ID)
			}
		}
		return err
	})
	return blocked, err
}

// ForwardServer reads server->client lines. Tool results and drifted
// tool lists are inspected as before; server-initiated requests
// (elicitation/sampling/roots), MRTR input_required results, -32042
// elicitation errors and model-facing notifications are inspected
// with the client-capability rules. Blocked server requests are
// answered on reply (toward the server) with a spec-shaped refusal
// and never reach the client; when reply is nil they are dropped.
// Blocked results are replaced with an error carrying the same id.
func (p *Proxy) ForwardServer(in io.Reader, out, reply io.Writer, toolForID func(id string) string) (int, error) {
	blocked := 0
	handle := func(line []byte) error {
		if isBatch(line) {
			if p.Guard.Policy.FailClosed {
				blocked++
				return nil // drop: no id to answer, never forward a batch
			}
			return writeLine(out, line)
		}
		var msg rpcMessage
		if json.Unmarshal(line, &msg) != nil {
			if p.Guard.Policy.FailClosed {
				blocked++
				return nil // drop: unparseable server bytes never reach the model fail-closed
			}
			return writeLine(out, line)
		}
		if dec, ok := p.InspectDuplicateKeys(line); ok {
			p.reportClientCap("duplicate keys (server)", dec.Findings)
			if !dec.Allow {
				blocked++
				if len(msg.ID) > 0 && msg.Method == "" {
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
				return nil // request/notification: drop, never forward ambiguous bytes
			}
		}
		if dec, ok := p.InspectEnvelope(line, "server"); ok {
			p.reportClientCap("envelope (server)", dec.Findings)
			if !dec.Allow {
				blocked++
				if len(msg.ID) > 0 && msg.Method == "" {
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
				return nil // ambiguous frame never reaches the client
			}
		}
		// Server-initiated request or notification.
		if msg.Method != "" {
			if len(msg.ID) == 0 {
				if dec, ok := p.InspectNotification(msg.Method, msg.Params); ok {
					p.reportClientCap(msg.Method, dec.Findings)
					if !dec.Allow {
						blocked++
						return nil // notifications have no response; drop
					}
				}
				return writeLine(out, line)
			}
			if dec, ok := p.InspectServerRequestID(msg.ID, msg.Method, msg.Params); ok {
				p.reportClientCap("request id (server)", dec.Findings)
				if !dec.Allow {
					blocked++
					return nil // duplicate in-flight id: drop, never answer on the shared id
				}
			}
			p.NoteServerTaskRequest(msg.ID, msg.Method, msg.Params)
			if msg.Method == "elicitation/create" {
				p.NoteElicitationRequest(msg.ID, msg.Params)
			}
			if dec, ok := p.InspectServerRequest(msg.Method, msg.Params); ok {
				p.reportClientCap(msg.Method, dec.Findings)
				if !dec.Allow {
					blocked++
					if reply == nil {
						return nil
					}
					return writeRefusal(reply, msg)
				}
			}
			return writeLine(out, line)
		}
		// Error objects are model-visible text: -32042 elicitation
		// payloads and every other error's message/data are inspected.
		if len(msg.Error) > 0 && len(msg.ID) > 0 {
			if dec, ok := p.InspectServerResponseID(msg.ID); ok {
				p.reportClientCap("response id (server)", dec.Findings)
				if !dec.Allow {
					blocked++
					return nil // duplicate answer never reaches the client
				}
			}
			if len(msg.Result) > 0 {
				dec := p.InspectResultAndError()
				blocked++
				p.reportClientCap("result+error", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			p.InspectTaskError(msg.ID, msg.Error)
			if dec, ok := p.InspectMethodNotFound(msg.ID, msg.Error); ok {
				p.reportClientCap("method not found", dec.Findings)
			}
			if dec, ok := p.InspectVersionErrorFor(msg.ID, msg.Error); ok && !dec.Allow {
				blocked++
				p.reportClientCap("version error", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectElicitationError(msg.Error); ok && !dec.Allow {
				blocked++
				p.reportClientCap("error -32042", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectErrorObject(msg.Error); ok && !dec.Allow {
				blocked++
				p.reportClientCap("error", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			return writeLine(out, line)
		}
		if len(msg.Result) > 0 && len(msg.ID) > 0 {
			if dec, ok := p.InspectServerResponseID(msg.ID); ok {
				p.reportClientCap("response id (server)", dec.Findings)
				if !dec.Allow {
					blocked++
					return nil // duplicate answer never reaches the client
				}
			}
			p.NoteInitializeResult(msg.Result)
			p.NoteServerResult(msg.Result)
			if dec, ok := p.InspectInitializeResult(msg.Result); ok {
				p.reportClientCap("initialize result", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if dec, ok := p.InspectModernMetaAcceptance(msg.ID); ok {
				p.reportClientCap("modern _meta acceptance", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if dec, ok := p.InspectModernResult(msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("discover result", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectInputRequiredFor(msg.ID, msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("input_required", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectCapabilityMismatchResult(msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("capability mismatch", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectSurfaceSnapshot(msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("silent surface change", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectExtensionListResult(msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("extension list result", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectResultMeta(msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("result meta", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if dec, ok := p.InspectServerTasksExtensionResult(msg.ID, msg.Result); ok {
				p.reportClientCap("server tasks extension result", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if dec, ok := p.InspectServerTaskInputResult(msg.ID, msg.Result); ok {
				p.reportClientCap("task inputRequests", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if dec, ok := p.InspectTaskResultFor(msg.ID, msg.Result); ok && !dec.Allow {
				blocked++
				p.reportClientCap("task result", dec.Findings)
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
			if p.Pins != nil {
				var list struct {
					Tools []guard.Tool `json:"tools"`
				}
				if json.Unmarshal(msg.Result, &list) == nil && len(list.Tools) > 0 {
					if drift := guard.CheckDrift(p.Pins, list.Tools); len(drift) > 0 {
						if p.OnDrift != nil {
							p.OnDrift(drift)
						}
						if p.Guard.Policy.FailClosed {
							blocked++
							return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: tool list drifted from approved pins (rug-pull check)")
						}
					}
				}
			}
			tool := ""
			if toolForID != nil {
				tool = toolForID(string(msg.ID))
			}
			if ann := surface.ScanResultContent(tool, msg.Result); len(ann) > 0 {
				dec := p.Guard.DecideExternal("result content", tool, toGuardFindings(ann))
				p.reportClientCap("result content", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			if dec, ok := p.InspectToolResult(tool, msg.Result); ok {
				p.reportClientCap("tool result", dec.Findings)
				if !dec.Allow {
					blocked++
					return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
				}
			}
			dec := p.Guard.InspectResult(tool, resultText(msg.Result))
			if !dec.Allow {
				blocked++
				return writeError(out, msg.ID, "blocked by mcp-hunt3r guard: "+dec.Reason)
			}
		}
		return writeLine(out, line)
	}
	err := scanLines(in, func(line []byte) error {
		before := blocked
		err := handle(line)
		if blocked > before {
			// A request the guard itself answered/refused is
			// answered, not in flight — unless it was a duplicate
			// in-flight id dropped without an answer, where the
			// original request still owns the id.
			var msg rpcMessage
			if json.Unmarshal(line, &msg) == nil && msg.Method != "" && len(msg.ID) > 0 && !p.duplicateIDDropped(msg.ID, "server") {
				p.MarkServerRequestAnswered(msg.ID)
			}
		}
		return err
	})
	return blocked, err
}

func (p *Proxy) reportClientCap(method string, findings []guard.Finding) {
	if p.OnClientCap != nil && len(findings) > 0 {
		p.OnClientCap(method, findings)
	}
}

func isBatch(line []byte) bool {
	trimmed := bytes.TrimSpace(line)
	return len(trimmed) > 0 && trimmed[0] == '['
}

// writeRefusal answers a blocked server-initiated request with the
// refusal shape that method defines: decline for elicitation, an
// empty root set for roots, -32601 for sampling (no decline exists).
func writeRefusal(w io.Writer, msg rpcMessage) error {
	switch msg.Method {
	case "elicitation/create":
		return writeResult(w, msg.ID, map[string]any{"action": "decline"})
	case "roots/list":
		return writeResult(w, msg.ID, map[string]any{"roots": []any{}})
	default:
		return writeRPCError(w, msg.ID, -32601, "blocked by mcp-hunt3r guard: "+msg.Method+" refused")
	}
}

func writeResult(w io.Writer, id json.RawMessage, result any) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": json.RawMessage(id), "result": result,
	})
	if err != nil {
		return err
	}
	return writeLine(w, data)
}

func writeRPCError(w io.Writer, id json.RawMessage, code int, message string) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error":   map[string]any{"code": code, "message": message},
	})
	if err != nil {
		return err
	}
	return writeLine(w, data)
}

// resultText extracts human/model-visible text from a server result
// (tools/call, prompts/get, resources/read): every content-block
// shape via surface.ExtractResultTexts, falling back to the raw JSON
// so an unrecognised shape still gets scanned instead of slipping
// past. Reading only content[].text let a benign text block mask an
// injection in an embedded resource or structuredContent.
func resultText(raw json.RawMessage) string {
	parts := surface.ExtractResultTexts(raw)
	if len(parts) == 0 {
		return string(raw)
	}
	return strings.Join(parts, "\n")
}

// ResultText is resultText for the benchmark runner, so corpus proxy
// cases exercise the same extraction the live proxy uses.
func ResultText(raw json.RawMessage) string { return resultText(raw) }

func scanLines(in io.Reader, fn func([]byte) error) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), MaxLineBytes)
	for sc.Scan() {
		line := sc.Bytes()
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		if err := fn(append([]byte{}, line...)); err != nil {
			return err
		}
	}
	return sc.Err()
}

func writeLine(w io.Writer, line []byte) error {
	// One Write call: both proxy directions share streams, and a
	// separate newline write could interleave with another line.
	_, err := w.Write(append(append([]byte{}, line...), '\n'))
	return err
}

func writeError(w io.Writer, id json.RawMessage, message string) error {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	data, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error":   map[string]any{"code": -32001, "message": message},
	})
	if err != nil {
		return err
	}
	return writeLine(w, data)
}

// SavePins persists an approved tool pin set (0600: it is a trust
// anchor, not world-readable config).
func SavePins(path string, pins guard.PinSet) error {
	data, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// LoadPins reads a saved pin set.
func LoadPins(path string) (guard.PinSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var pins guard.PinSet
	if err := json.Unmarshal(data, &pins); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pins, nil
}

// AppendAudit appends audit entries as JSONL (0600). Entries hold
// verdicts and rule IDs only, never payloads.
func AppendAudit(path string, entries []guard.AuditEntry) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// InspectDuplicateKeys judges one raw line for duplicate (or
// case-variant) JSON object keys before any decoded form picks a
// winner. ok=false means the line is clean.
func (p *Proxy) InspectDuplicateKeys(line []byte) (guard.Decision, bool) {
	findings := surface.ScanDuplicateKeys("", line)
	if len(findings) == 0 {
		return guard.Decision{}, false
	}
	return p.Guard.DecideExternal("duplicate keys", "", toGuardFindings(findings)), true
}
