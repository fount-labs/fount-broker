// Package jobreach is which policy destinations a Cloud job's broker carries
// (fount docs/plans/new-tab-agent-threads.md §9, open question 5). The job's
// broker holds the job's credential, and anything in the job's sandbox, a
// script included, can reach its socket, so it carries only what the job
// itself needs, never the rest of the policy (openrouter.chat_completions,
// fount.feedback_report, …):
//
//   - an agent job: its model route's destination, tinfoil.convert_file for
//     the pages ferrules couldn't OCR, and the web its rule allows
//     (tinfoil.websearch with search or fetch, tinfoil.webfetch with fetch);
//   - the index step: tinfoil.convert_file;
//   - an agent job whose model route isn't one a Cloud job may use: nothing.
//
// The relay works it out from the coordinator's first frame alone: the mode,
// the web rule and the model route in fount-runner's job file (config.route,
// which job.ts's JobConfig reads). Nothing the supervisor or the sandbox sends
// can widen it.
package jobreach

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
)

const (
	DestTinfoilChat = "tinfoil.chat_completions"
	DestConvertFile = "tinfoil.convert_file"
)

// modelRoutes maps the model routes a Cloud job may use (fount's BrokerRoute)
// to the destinations each needs. Only Tinfoil: its models run in attested
// enclaves. OpenRouter's providers can read what they're sent, so a Cloud job
// naming "openrouter" or "openrouter_byok" reaches nothing.
var modelRoutes = map[string][]string{
	"tinfoil": {DestTinfoilChat},
}

// Reach is the destinations one job may name.
type Reach struct {
	dests []string
}

// Of is the reach of a job of mode with the web rule web and fount-runner's
// job file jobFile, as the coordinator sent them.
func Of(mode jobwire.Mode, web *jobweb.Web, jobFile []byte) Reach {
	switch mode {
	case jobwire.ModeIndex:
		return Reach{dests: []string{DestConvertFile}}
	case jobwire.ModeAgent:
	default:
		return Reach{}
	}
	model, ok := modelRoutes[modelRoute(jobFile)]
	if !ok {
		return Reach{}
	}
	dests := append(slices.Clone(model), DestConvertFile)
	if web != nil && web.Check() == nil {
		switch web.Mode {
		case jobweb.ModeFetch:
			dests = append(dests, jobweb.DestSearch, jobweb.DestFetch)
		case jobweb.ModeSearch:
			dests = append(dests, jobweb.DestSearch)
		}
	}
	slices.Sort(dests)
	return Reach{dests: slices.Compact(dests)}
}

// modelRoute is config.route in the job file, read by exact key as job.ts
// reads it; "" if there's none. The job file is the coordinator's, and only
// "tinfoil" maps to anything, so a file the runner reads otherwise can only
// leave the job reaching less than its agent tries.
func modelRoute(jobFile []byte) string {
	var file map[string]json.RawMessage
	if json.Unmarshal(jobFile, &file) != nil {
		return ""
	}
	var config map[string]json.RawMessage
	if json.Unmarshal(file["config"], &config) != nil {
		return ""
	}
	var route string
	if json.Unmarshal(config["route"], &route) != nil {
		return ""
	}
	return route
}

// Destinations is the reach, sorted.
func (r Reach) Destinations() []string { return slices.Clone(r.dests) }

// Allows says the job may name dest.
func (r Reach) Allows(dest string) bool {
	_, found := slices.BinarySearch(r.dests, dest)
	return found
}

// Check refuses a destination out of the job's reach, before anything is sent.
func (r Reach) Check(dest string) error {
	if r.Allows(dest) {
		return nil
	}
	if len(r.dests) == 0 {
		return fmt.Errorf("%w: this job reaches nothing", ErrOutOfReach)
	}
	return fmt.Errorf("%w: this job reaches only %s", ErrOutOfReach, strings.Join(r.dests, ", "))
}

// ErrOutOfReach is a destination the job's broker doesn't carry for it.
var ErrOutOfReach = errors.New("not a destination this job may reach")

// Gate is a broker.Gate that refuses what's out of reach, then asks web.
func (r Reach) Gate(web *jobweb.Rule) func(dest string, body []byte) (func([]byte), error) {
	return func(dest string, body []byte) (func([]byte), error) {
		if err := r.Check(dest); err != nil {
			return nil, err
		}
		return web.Gate(dest, body)
	}
}
