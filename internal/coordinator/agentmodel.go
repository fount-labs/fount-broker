package coordinator

import (
	"encoding/json"
	"fmt"
	"log"
	"time"
)

// Each agent's model (fount docs/plans/email-only-agents.md C8). An admin
// picks it with setModel from the Tinfoil models below; a job runs on its
// agent's model as it starts. An agent that never picked one runs on
// Config.JobConfig's.

const modelSettingsPath = prefixRecord + "model.json"

// agentModel is a model an agent may pick, with what fount's JobConfig says
// of it: the ids on the wire, the name and the limits (Fount's
// src/lib/models/registry.ts, MODEL_REGISTRY).
type agentModel struct {
	ID      string
	Name    string
	Context int
	Output  int
}

// agentModels are Fount's verifiably private models: Tinfoil's, served in
// attested enclaves. No other model reaches a Cloud job's broker
// (jobreach), so none other is offered.
var agentModels = []agentModel{
	{ID: "kimi-k3-1-pro", Name: "Kimi K3.1 Pro", Context: 256000, Output: 65536},
	{ID: "glm-5-3", Name: "GLM 5.3", Context: 1048576, Output: 131072},
	{ID: "deepseek-v4-1-flash", Name: "V4.1 Flash", Context: 1048576, Output: 131072},
}

func agentModelOf(id string) (agentModel, bool) {
	for _, m := range agentModels {
		if m.ID == id {
			return m, true
		}
	}
	return agentModel{}, false
}

func agentModelIDs() []string {
	ids := make([]string, len(agentModels))
	for i, m := range agentModels {
		ids[i] = m.ID
	}
	return ids
}

// modelSettings is the agent's model. "" is Config.JobConfig's.
type modelSettings struct {
	Model    string `json:"model,omitempty"`
	Revision uint64 `json:"revision"`
}

func loadModelSettings(t *Tree) (*modelSettings, error) {
	ms := &modelSettings{}
	if _, err := readJSON(t, modelSettingsPath, ms); err != nil {
		return nil, err
	}
	if _, ok := agentModelOf(ms.Model); !ok {
		ms.Model = ""
	}
	return ms, nil
}

type modelArgs struct {
	Model        string `json:"model"`
	BaseRevision uint64 `json:"baseRevision"`
}

// applyModel is setModel {model, baseRevision}, an admin's: one of
// agentModels, or "" for the coordinator's.
func (c *Coordinator) applyModel(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	var a modelArgs
	if err := decodeArgs(env.Args, &a); err != nil {
		return OpResult{}, err
	}
	if _, ok := agentModelOf(a.Model); !ok && a.Model != "" {
		return OpResult{}, fmt.Errorf("%w: model is one of %q, or empty for the default", ErrInvalid, agentModelIDs())
	}
	hash := argsHash("", env.Kind, a)
	var result OpResult
	err := c.change(workerID, device, func(t *Tree) error {
		ops, err := loadOpLog(t, workerOps)
		if err != nil {
			return err
		}
		if r, ok := retried(ops, env.OpID, hash, 0); ok {
			result = r
			return nil
		}
		ms, err := loadModelSettings(t)
		if err != nil {
			return err
		}
		if err := stale(a.BaseRevision, ms.Revision); err != nil {
			result = refused(ms.Revision, CodeWorkerChanged)
			result.Detail = err.(refusal).detail
			return nil
		}
		ms.Revision++
		ms.Model = a.Model
		result = OpResult{OK: true, Revision: ms.Revision}
		ops[env.OpID] = loggedOp{ArgsHash: hash, Revision: ms.Revision, Result: result, At: time.Now().UTC()}
		if err := writeJSON(t, modelSettingsPath, ms); err != nil {
			return err
		}
		return saveOpLog(t, workerOps, ops)
	})
	return result, err
}

// jobConfigOf is a job's model settings: config, the job's as queued, on
// the agent's model when it picked one. The rest of config (what the job may
// do, memory, scripts) stays as it is. Reasoning settings go: their levels
// are each model's own, and a model runs at its own default without them.
func jobConfigOf(t *Tree, config json.RawMessage) (json.RawMessage, error) {
	ms, err := loadModelSettings(t)
	if err != nil || ms.Model == "" || len(config) == 0 {
		return config, err
	}
	m, _ := agentModelOf(ms.Model)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(config, &fields); err != nil {
		return nil, fmt.Errorf("the job's model settings: %w", err)
	}
	var current string
	_ = json.Unmarshal(fields["modelId"], &current)
	if current == m.ID {
		return config, nil
	}
	info := map[string]json.RawMessage{}
	if raw, ok := fields["modelInfo"]; ok {
		if err := json.Unmarshal(raw, &info); err != nil {
			return nil, fmt.Errorf("the job's model info: %w", err)
		}
	}
	set := func(into map[string]json.RawMessage, key string, v any) {
		into[key], _ = json.Marshal(v)
	}
	set(info, "id", m.ID)
	set(info, "name", m.Name)
	set(info, "limit", map[string]int{"context": m.Context, "output": m.Output})
	set(fields, "model", m.ID)
	set(fields, "modelId", m.ID)
	set(fields, "providerId", "tinfoil")
	set(fields, "route", "tinfoil")
	set(fields, "modelInfo", info)
	delete(fields, "reasoningEffort")
	delete(fields, "useReasoning")
	return json.Marshal(fields)
}

// modelIDOf is the model id job settings config name, "" if none.
func modelIDOf(config json.RawMessage) string {
	var c struct {
		ModelID string `json:"modelId"`
	}
	_ = json.Unmarshal(config, &c)
	return c.ModelID
}

// noteJobModel keeps the model jobID runs on, on its record.
func (c *Coordinator) noteJobModel(jobID, model string) {
	if model == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	j, ok := c.state.Jobs[jobID]
	if !ok || j.Model == model {
		return
	}
	j.Model = model
	if err := c.state.Save(c.cfg.StateDir); err != nil {
		log.Printf("job %s: its model isn't kept: %v", jobID, err)
	}
}

// defaultModel is the model id of Config.JobConfig, "" if it names none.
func (c *Coordinator) defaultModel() string {
	return modelIDOf(c.cfg.JobConfig)
}
