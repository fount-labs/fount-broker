package coordinator

import (
	"encoding/json"
	"errors"
	"testing"
)

func setModel(t *testing.T, c *Coordinator, w Worker, opID, model string, base uint64) OpResult {
	t.Helper()
	raw, _ := json.Marshal(modelArgs{Model: model, BaseRevision: base})
	res, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: opID, Kind: "setModel", Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// jobModel is the model settings job i ran with.
func jobModel(t *testing.T, r *webRunner, i int) map[string]any {
	t.Helper()
	rj, _ := r.job(i)
	var config map[string]any
	if err := json.Unmarshal(rj.Config, &config); err != nil {
		t.Fatalf("job %d's config %s: %v", i, rj.Config, err)
	}
	return config
}

func TestSetModelTakesOnlyTinfoilModels(t *testing.T) {
	c, _, w := newWebCoordinator(t)
	if res := setModel(t, c, w, "op_m1", "kimi-k3-1-pro", 0); !res.OK || res.Revision != 1 {
		t.Fatalf("setModel: %+v", res)
	}
	if res := setModel(t, c, w, "op_m2", "glm-5-3", 0); res.OK || res.Code != CodeWorkerChanged {
		t.Fatalf("a stale base: %+v", res)
	}
	if res := setModel(t, c, w, "op_m1", "kimi-k3-1-pro", 0); !res.OK || res.Revision != 1 {
		t.Fatalf("a retry: %+v", res)
	}
	for _, bad := range []string{"claude-opus-5.5", "gpt-5.5", "Kimi-K3-1-Pro", "m", " glm-5-3"} {
		raw, _ := json.Marshal(modelArgs{Model: bad, BaseRevision: 1})
		if _, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_bad", Kind: "setModel", Args: raw}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("model %q: %v", bad, err)
		}
	}
	if _, err := c.applyWorkerOp(anyDevice, w.ID, workerOpEnvelope{OpID: "op_extra", Kind: "setModel", Args: json.RawMessage(`{"model":"glm-5-3","baseRevision":1,"route":"openrouter"}`)}); err == nil {
		t.Fatal("an unknown argument was taken")
	}
	if role, ok := opRole("setModel"); !ok || role != RoleAdmin {
		t.Fatalf("role %v", role)
	}
	// "" is back to the coordinator's.
	if res := setModel(t, c, w, "op_m3", "", 1); !res.OK || res.Revision != 2 {
		t.Fatalf("clearing: %+v", res)
	}
}

func TestAJobRunsOnItsAgentsModel(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	c.cfg.JobConfig = json.RawMessage(`{"model":"deepseek-v4-1-flash","providerId":"tinfoil","modelId":"deepseek-v4-1-flash","route":"tinfoil",` +
		`"modelInfo":{"id":"deepseek-v4-1-flash","name":"V4.1 Flash","limit":{"context":1048576,"output":131072},"tool_call":true,"cost":{"input":0,"output":0}},` +
		`"reasoningEffort":"xhigh","supportsTools":true,"supportsImages":false,"memoryEnabled":false,"scriptsApproved":true}`)

	tid := startThread(t, c, w, "op_start", "Summarize").ThreadID
	waitThread(t, c, w, tid, "the first turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	if got := jobModel(t, r, 0); got["modelId"] != "deepseek-v4-1-flash" || got["reasoningEffort"] != "xhigh" {
		t.Fatalf("an agent without a model ran on %v", got)
	}

	if res := setModel(t, c, w, "op_kimi", "kimi-k3-1-pro", 0); !res.OK {
		t.Fatalf("setModel: %+v", res)
	}
	tid = startThread(t, c, w, "op_again", "Again").ThreadID
	waitThread(t, c, w, tid, "the second turn", func(th *threadRecord) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return th.Status == StatusIdle && len(r.jobs) == 2
	})
	got := jobModel(t, r, 1)
	info, _ := got["modelInfo"].(map[string]any)
	limit, _ := info["limit"].(map[string]any)
	switch {
	case got["model"] != "kimi-k3-1-pro" || got["modelId"] != "kimi-k3-1-pro" || got["providerId"] != "tinfoil" || got["route"] != "tinfoil":
		t.Fatalf("the agent's job ran on %v", got)
	case info["id"] != "kimi-k3-1-pro" || info["name"] != "Kimi K3.1 Pro" || limit["context"] != float64(256000) || limit["output"] != float64(65536):
		t.Fatalf("model info %v", info)
	case info["tool_call"] != true || got["scriptsApproved"] != true || got["supportsTools"] != true:
		t.Fatalf("the rest of the settings changed: %v", got)
	}
	if _, ok := got["reasoningEffort"]; ok {
		t.Fatalf("another model's reasoning effort went with it: %v", got)
	}
}

// Two agents with different models: each job runs on its own agent's.
func TestEachAgentsJobsRunOnItsOwnModel(t *testing.T) {
	c, r, w1 := newWebCoordinator(t)
	w2, err := c.CreateWorker("acme", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res := setModel(t, c, w1, "op_a", "glm-5-3", 0); !res.OK {
		t.Fatalf("setModel: %+v", res)
	}
	if res := setModel(t, c, w2, "op_b", "deepseek-v4-1-flash", 0); !res.OK {
		t.Fatalf("setModel: %+v", res)
	}
	t1 := startThread(t, c, w1, "op_s1", "one").ThreadID
	waitThread(t, c, w1, t1, "w1's turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	t2 := startThread(t, c, w2, "op_s2", "two").ThreadID
	waitThread(t, c, w2, t2, "w2's turn", func(th *threadRecord) bool { return th.Status == StatusIdle })
	if got := jobModel(t, r, 0); got["modelId"] != "glm-5-3" {
		t.Fatalf("w1's job ran on %v", got)
	}
	if got := jobModel(t, r, 1); got["modelId"] != "deepseek-v4-1-flash" {
		t.Fatalf("w2's job ran on %v", got)
	}
	// Each job keeps the model it ran on, and its turn says it.
	for _, c1 := range []struct {
		w     Worker
		tid   string
		model string
	}{{w1, t1, "glm-5-3"}, {w2, t2, "deepseek-v4-1-flash"}} {
		th, err := c.thread(anyDevice, c1.w.ID, c1.tid)
		if err != nil || len(th.Jobs) != 1 {
			t.Fatalf("thread %+v %v", th, err)
		}
		if j, _ := c.Job(th.Jobs[0].ID); j.Model != c1.model {
			t.Fatalf("the job kept model %q, want %q", j.Model, c1.model)
		}
		data, _ := json.Marshal(th.view())
		var v struct {
			Entries []map[string]any `json:"entries"`
		}
		json.Unmarshal(data, &v)
		turns := 0
		for _, e := range v.Entries {
			if e["kind"] == "agent-turn" {
				turns++
				if e["model"] != c1.model {
					t.Fatalf("the turn says model %v, want %s", e["model"], c1.model)
				}
			}
		}
		if turns != 1 {
			t.Fatalf("%d turns in %s", turns, data)
		}
	}
}

// A running turn shows the model its job runs on, not only once it ends.
func TestARunningTurnShowsItsModel(t *testing.T) {
	c, r, w := newWebCoordinator(t)
	r.hold, r.started = make(chan struct{}), make(chan struct{}, 1)
	defer close(r.hold)
	if res := setModel(t, c, w, "op_a", "glm-5-3", 0); !res.OK {
		t.Fatalf("setModel: %+v", res)
	}
	tid := startThread(t, c, w, "op_s1", "one").ThreadID
	<-r.started
	// The stored thread, as a watcher has it, not one a read brings up to
	// date.
	var th *threadRecord
	if err := c.view(w.ID, anyDevice, func(tr *Tree) (err error) {
		th, err = loadThread(tr, tid)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(th.view())
	var v struct {
		Entries []map[string]any `json:"entries"`
	}
	json.Unmarshal(data, &v)
	for _, e := range v.Entries {
		if e["kind"] == "agent-turn" {
			if e["model"] != "glm-5-3" {
				t.Fatalf("the running turn says model %v: %s", e["model"], data)
			}
			return
		}
	}
	t.Fatalf("no turn in %s", data)
}

// GET /workers/{id}/mail, which the app reads for an agent's settings,
// carries its model, setModel's base, the models it takes and the default.
func TestTheMailViewShowsTheModel(t *testing.T) {
	r := newMailRig(t, MailConfig{})
	w, _ := r.worker()
	v, err := r.c.mailView(anyDevice, w.ID)
	if err != nil || v.Model != "" || v.ModelRevision != 0 || len(v.Models) != 3 || v.DefaultModel != "" {
		t.Fatalf("before: %+v %v", v, err)
	}
	if res := r.workerOp(w.ID, "op_m", "setModel", modelArgs{Model: "glm-5-3"}); !res.OK {
		t.Fatalf("setModel: %+v", res)
	}
	v, _ = r.c.mailView(anyDevice, w.ID)
	data, _ := json.Marshal(v)
	var got map[string]any
	json.Unmarshal(data, &got)
	if got["model"] != "glm-5-3" || got["modelRevision"] != float64(1) || len(got["models"].([]any)) != 3 {
		t.Fatalf("view %s", data)
	}
	c := &Coordinator{cfg: Config{JobConfig: json.RawMessage(`{"model":"deepseek-v4-1-flash","modelId":"deepseek-v4-1-flash"}`)}}
	if got := c.defaultModel(); got != "deepseek-v4-1-flash" {
		t.Fatalf("default %q", got)
	}
}
