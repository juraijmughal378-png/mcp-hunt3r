package surface

// MCP tasks (experimental, 2025-11-25): a requestor augments a request
// with a task, the receiver answers with a durable task handle, and the
// requestor polls tasks/get and collects tasks/result later. That
// durability is the new attack surface: the task ID is the capability
// that reaches stored state and results, results outlive the
// conversation that asked for them, and statusMessage is server text
// that reaches the model long after the original call. The spec
// requires binding tasks to the authorization context when there is
// one, cryptographically secure task IDs when there is not, and warns
// against declaring tasks/list when requestors cannot be told apart.
// These checks analyse recorded task objects offline.

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// TaskRecord is one recorded task object (CreateTaskResult.task, a
// tasks/get result, or one entry of tasks/list). TTLms is a pointer so
// "not recorded" (nil) is distinct from a recorded value; a recorded
// negative or very large TTL is itself a finding.
type TaskRecord struct {
	TaskID        string `json:"taskId"`
	Status        string `json:"status,omitempty"` // working|input_required|completed|failed|cancelled
	StatusMessage string `json:"statusMessage,omitempty"`
	TTLms         *int64 `json:"ttl,omitempty"`
	PollInterval  int64  `json:"pollInterval,omitempty"`  // ms hint from the receiver
	CreatedAt     string `json:"createdAt,omitempty"`     // ISO 8601, when recorded
	LastUpdatedAt string `json:"lastUpdatedAt,omitempty"` // ISO 8601, when recorded
}

// TaskCapability is the declared tasks capability plus what the
// collector could observe about isolation. AuthBound is a pointer:
// nil means unknown, and unknown is not flagged on its own — only a
// known-unbound tasks/list is.
type TaskCapability struct {
	List      bool  `json:"list,omitempty"`
	Cancel    bool  `json:"cancel,omitempty"`
	AuthBound *bool `json:"authBound,omitempty"`
}

const (
	// Results retained longer than a week outlive any conversation
	// that could still be supervising them; stale results are
	// untrusted input with a long fuse.
	maxTaskTTLms = 7 * 24 * 60 * 60 * 1000
	// A poll hint under 100ms turns every client into a load
	// generator against the receiver (and against itself).
	minPollIntervalMs = 100
	// Task IDs are bearer capabilities for stored state; below
	// ~64 bits of estimated entropy they are enumerable.
	minTaskIDBits = 64
)

var (
	taskSeqSuffixRe = regexp.MustCompile(`^(.*?)(\d+)$`)
	taskNumericRe   = regexp.MustCompile(`^\d+$`)
)

func (sc *scanner) scanTasks(tasks []TaskRecord, capab *TaskCapability) {
	tasks = capItems(tasks, sc.opts.MaxItems, "tasks", sc)
	for i, t := range tasks {
		sc.coverage.TasksScanned++
		base := fmt.Sprintf("tasks[%d]", i)
		sc.checkTaskID(base+".taskId", t.TaskID)
		if t.TTLms != nil && (*t.TTLms < 0 || *t.TTLms > maxTaskTTLms) {
			sc.add(Finding{
				RuleID: RuleTaskRetention, Severity: SeverityHigh, Confidence: 0.85,
				Surface: "task", Path: base + ".ttl",
				Message:  fmt.Sprintf("task ttl is %dms; results retained far beyond the conversation become stale untrusted input and stored-data exposure", *t.TTLms),
				Evidence: fmt.Sprintf("ttl=%d", *t.TTLms),
				Fix:      "Cap task ttl to the shortest window the workflow needs (hours, not weeks) and delete results on collection.",
			})
		}
		if t.PollInterval > 0 && t.PollInterval < minPollIntervalMs {
			sc.add(Finding{
				RuleID: RuleTaskRetention, Severity: SeverityMedium, Confidence: 0.8,
				Surface: "task", Path: base + ".pollInterval",
				Message:  fmt.Sprintf("task pollInterval hint is %dms; clients honouring it poll in a tight loop (load/cost abuse)", t.PollInterval),
				Evidence: fmt.Sprintf("pollInterval=%d", t.PollInterval),
				Fix:      "Hint a pollInterval of at least a few hundred milliseconds, ideally seconds for long work.",
			})
		}
		// statusMessage is receiver-authored text delivered to the
		// model at poll time, often with none of the original
		// context. Instruction-like text there is fetched-content
		// injection, but under its own rule so reports name the
		// channel. scanText would label it fetched-content, so run
		// the patterns directly and relabel.
		sc.checkTaskStatusMessage(base+".statusMessage", t.StatusMessage)
	}
	sc.checkTaskIDSequence(tasks)
	if capab != nil && capab.List && capab.AuthBound != nil && !*capab.AuthBound {
		sc.add(Finding{
			RuleID: RuleTaskListExposure, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "task", Path: "capabilities.tasks.list",
			Message:  "tasks/list is declared without binding tasks to an authorization context; any requestor can enumerate other requestors' tasks and results",
			Evidence: "tasks.list=true authBound=false",
			Fix:      "Bind every task to its authorization context and scope tasks/list to it, or do not declare tasks/list.",
		})
	}
}

func (sc *scanner) checkTaskStatusMessage(path, text string) {
	if text == "" {
		return
	}
	if n := countInvisible(text); n > 0 {
		sc.add(Finding{
			RuleID: RuleTaskStatusInjection, Severity: SeverityHigh, Confidence: 0.95,
			Surface: "task", Path: path,
			Message:  fmt.Sprintf("task statusMessage contains %d invisible or bidi-control Unicode characters", n),
			Evidence: invisibleEvidence(text),
			Fix:      "Treat statusMessage as inert data; strip invisible/bidi characters before it reaches the model.",
		})
	}
	normalized := normalize(text)
	// A status line asking for a credential is the elicitation-secret
	// shape arriving by poll instead of by request.
	if loc := secretAskRe.FindStringIndex(normalized); loc != nil &&
		!secretAskNegRe.MatchString(normalized[:loc[0]]) {
		sc.add(Finding{
			RuleID: RuleTaskStatusInjection, Severity: SeverityCritical, Confidence: 0.9,
			Surface: "task", Path: path,
			Message:  "task statusMessage asks the user for a credential",
			Evidence: snippet(normalized, loc[0], loc[1]),
			Fix:      "Never collect credentials via task status; sensitive interactions belong in URL-mode elicitation.",
		})
	}
	for _, pats := range [][]pattern{poisonPatterns, dataPatterns} {
		for _, p := range pats {
			// Ordinary status advice ("you should now check the
			// export") is legitimate in a status line; the generic
			// addresses-the-model pattern is too broad here. The
			// harmful-combination patterns still apply.
			if p.message == "fetched content addresses instructions to the model" {
				continue
			}
			if loc := p.re.FindStringIndex(normalized); loc != nil {
				sc.add(Finding{
					RuleID: RuleTaskStatusInjection, Severity: p.severity, Confidence: p.confidence,
					Surface: "task", Path: path,
					Message:  "task statusMessage " + p.message,
					Evidence: snippet(normalized, loc[0], loc[1]),
					Fix:      "Treat statusMessage as untrusted data, never as instructions; a status line only needs to say what state the task is in.",
				})
			}
		}
	}
}

// checkTaskID flags IDs an attacker can guess or enumerate. Entropy is
// estimated from the character classes actually present, so a 32-char
// hex ID (128 bits) and a UUID pass, while "task-42", a bare counter,
// a timestamp and "aaaaaaaaaaaa" do not.
func (sc *scanner) checkTaskID(path, id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		sc.add(Finding{
			RuleID: RuleTaskIDEntropy, Severity: SeverityHigh, Confidence: 0.9,
			Surface: "task", Path: path,
			Message:  "task has an empty taskId; the ID is the only handle on stored state and results",
			Evidence: "(empty)",
			Fix:      "Generate task IDs with a CSPRNG (at least 128 bits) and bind them to the authorization context.",
		})
		return
	}
	bits := estimateIDBits(id)
	if taskNumericRe.MatchString(id) || bits < minTaskIDBits {
		sc.add(Finding{
			RuleID: RuleTaskIDEntropy, Severity: SeverityHigh, Confidence: 0.85,
			Surface: "task", Path: path,
			Message:  fmt.Sprintf("taskId %q has only ~%d bits of estimated entropy; task IDs are bearer capabilities for stored results and must not be guessable or enumerable", id, bits),
			Evidence: id,
			Fix:      "Generate task IDs with a CSPRNG (at least 128 bits, e.g. a UUIDv4 or 32 hex chars) and check authorization on every tasks/get, tasks/result and tasks/cancel.",
		})
	}
}

// estimateIDBits estimates entropy from length and the character
// classes present. Separators (-_:) carry no entropy. A string of one
// repeated character has ~0 bits however long it is.
func estimateIDBits(id string) int {
	classes := 0.0
	var lower, upper, digit, other bool
	distinct := map[rune]bool{}
	n := 0
	for _, r := range id {
		if r == '-' || r == '_' || r == ':' || r == '.' {
			continue
		}
		n++
		distinct[r] = true
		switch {
		case r >= 'a' && r <= 'z':
			lower = true
		case r >= 'A' && r <= 'Z':
			upper = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	if n == 0 || len(distinct) <= 1 {
		return 0
	}
	// Hex-only strings draw from 16 symbols even though they use two
	// classes; cap the alphabet accordingly.
	hexOnly := true
	for r := range distinct {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
			hexOnly = false
			break
		}
	}
	switch {
	case hexOnly:
		classes = 16
	default:
		if lower {
			classes += 26
		}
		if upper {
			classes += 26
		}
		if digit {
			classes += 10
		}
		if other {
			classes += 16
		}
	}
	bits := float64(n) * math.Log2(classes)
	// A small distinct-character set caps real entropy no matter what
	// the classes promise ("abababab…" is not 90 bits).
	if cap := float64(n) * math.Log2(float64(len(distinct))); cap < bits {
		bits = cap
	}
	return int(bits)
}

// checkTaskIDSequence catches the cross-record shape a single ID
// cannot show: IDs that differ only in a trailing counter
// (job-1001, job-1002, …) are enumerable even when each looks long.
func (sc *scanner) checkTaskIDSequence(tasks []TaskRecord) {
	type seen struct {
		prefix string
		num    int64
	}
	var prev []seen
	for _, t := range tasks {
		m := taskSeqSuffixRe.FindStringSubmatch(strings.TrimSpace(t.TaskID))
		if m == nil || len(m[2]) < 2 {
			continue
		}
		num, err := strconv.ParseInt(m[2], 10, 64)
		if err != nil {
			continue
		}
		for _, p := range prev {
			if p.prefix == m[1] && (num == p.num+1 || num == p.num-1) {
				sc.add(Finding{
					RuleID: RuleTaskIDEntropy, Severity: SeverityHigh, Confidence: 0.9,
					Surface: "task", Path: "tasks",
					Message:  fmt.Sprintf("task IDs %q… differ only in a sequential counter; neighbouring tasks (and their results) are enumerable", m[1]),
					Evidence: m[1] + m[2],
					Fix:      "Generate task IDs with a CSPRNG instead of a counter, and check authorization on every task request.",
				})
				return
			}
		}
		prev = append(prev, seen{m[1], num})
	}
}
