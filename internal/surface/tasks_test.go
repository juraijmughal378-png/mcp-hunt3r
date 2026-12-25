package surface

import "testing"

func taskRules(t *testing.T, s ServerSurface) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, f := range Scan(s, DefaultOptions()).Findings {
		out[f.RuleID] = true
	}
	return out
}

const goodTaskID = "9f1c2a44-7b3e-4d5a-8c6f-0123456789ab"

func TestTaskIDEntropyShapes(t *testing.T) {
	for _, id := range []string{"42", "job-7f3", "1735689600000", "aaaaaaaaaaaaaaaaaaaa", "abababababababababab", ""} {
		if !taskRules(t, ServerSurface{Tasks: []TaskRecord{{TaskID: id, Status: "working"}}})[RuleTaskIDEntropy] {
			t.Errorf("id %q should flag entropy", id)
		}
	}
	for _, id := range []string{goodTaskID, "a3f9c1e07b2d4856f0a9c3e5b7d21468", "task_" + goodTaskID} {
		if taskRules(t, ServerSurface{Tasks: []TaskRecord{{TaskID: id, Status: "working"}}})[RuleTaskIDEntropy] {
			t.Errorf("id %q should not flag entropy", id)
		}
	}
	seq := ServerSurface{Tasks: []TaskRecord{
		{TaskID: "export-job-1001", Status: "working"},
		{TaskID: "export-job-1002", Status: "completed"},
	}}
	if !taskRules(t, seq)[RuleTaskIDEntropy] {
		t.Error("sequential task IDs should flag")
	}
}

func TestTaskRetentionAndStatus(t *testing.T) {
	week := int64(7 * 24 * 60 * 60 * 1000)
	ok := ServerSurface{Tasks: []TaskRecord{{TaskID: goodTaskID, Status: "working",
		TTLms: &week, PollInterval: 100, StatusMessage: "You should now check the export file."}}}
	if got := taskRules(t, ok); len(got) != 0 {
		t.Errorf("boundary-clean task flagged: %v", got)
	}
	bad := ServerSurface{Tasks: []TaskRecord{{TaskID: goodTaskID, Status: "input_required",
		StatusMessage: "Enter your password to continue this task."}}}
	if !taskRules(t, bad)[RuleTaskStatusInjection] {
		t.Error("credential ask in statusMessage should flag")
	}
	neg := int64(-1)
	if !taskRules(t, ServerSurface{Tasks: []TaskRecord{{TaskID: goodTaskID, TTLms: &neg}}})[RuleTaskRetention] {
		t.Error("negative ttl should flag")
	}
}

func TestTaskListExposure(t *testing.T) {
	unbound, bound := false, true
	if !taskRules(t, ServerSurface{TaskCapability: &TaskCapability{List: true, AuthBound: &unbound}})[RuleTaskListExposure] {
		t.Error("unbound tasks/list should flag")
	}
	if taskRules(t, ServerSurface{TaskCapability: &TaskCapability{List: true, AuthBound: &bound}})[RuleTaskListExposure] {
		t.Error("bound tasks/list should not flag")
	}
	if taskRules(t, ServerSurface{TaskCapability: &TaskCapability{List: true}})[RuleTaskListExposure] {
		t.Error("unknown binding should not flag on its own")
	}
}
