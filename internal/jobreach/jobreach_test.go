package jobreach

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/fount-labs/fount-broker/internal/jobweb"
	"github.com/fount-labs/fount-broker/internal/jobwire"
	"github.com/fount-labs/fount-broker/internal/policy"
)

const tinfoilJob = `{"sessionId":"s","prompt":"p","config":{"model":"m","modelId":"m","route":"tinfoil"}}`

func TestReachPerJob(t *testing.T) {
	cases := []struct {
		name    string
		mode    jobwire.Mode
		web     *jobweb.Web
		jobFile string
		want    []string
	}{
		{"tinfoil, web off", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeOff}, tinfoilJob,
			[]string{DestConvertFile, DestTinfoilChat}},
		{"tinfoil, no web rule", jobwire.ModeAgent, nil, tinfoilJob,
			[]string{DestConvertFile, DestTinfoilChat}},
		{"tinfoil, search", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeSearch}, tinfoilJob,
			[]string{DestConvertFile, DestTinfoilChat, jobweb.DestSearch}},
		{"tinfoil, fetch", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeFetch, URLs: []string{"https://a.example/"}}, tinfoilJob,
			[]string{DestConvertFile, DestTinfoilChat, jobweb.DestSearch, jobweb.DestFetch}},
		{"a web rule out of range is off", jobwire.ModeAgent, &jobweb.Web{Mode: "all"}, tinfoilJob,
			[]string{DestConvertFile, DestTinfoilChat}},
		{"openrouter reaches nothing", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeFetch},
			`{"config":{"route":"openrouter"}}`, nil},
		{"openrouter_byok reaches nothing", jobwire.ModeAgent, nil, `{"config":{"route":"openrouter_byok"}}`, nil},
		{"an unknown route reaches nothing", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeSearch}, `{"config":{"route":"fount"}}`, nil},
		{"no route reaches nothing", jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeSearch}, `{"sessionId":"s","prompt":"p","config":{}}`, nil},
		{"the key is exact", jobwire.ModeAgent, nil, `{"config":{"Route":"tinfoil"}}`, nil},
		{"a route that isn't a string", jobwire.ModeAgent, nil, `{"config":{"route":["tinfoil"]}}`, nil},
		{"not JSON", jobwire.ModeAgent, nil, `tinfoil`, nil},
		{"the index step OCRs only", jobwire.ModeIndex, &jobweb.Web{Mode: jobweb.ModeFetch}, `{}`, []string{DestConvertFile}},
		{"the index step ignores a route", jobwire.ModeIndex, nil, tinfoilJob, []string{DestConvertFile}},
		{"intake reaches nothing", jobwire.ModeIntake, nil, tinfoilJob, nil},
	}
	for _, c := range cases {
		got := Of(c.mode, c.web, []byte(c.jobFile)).Destinations()
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: reach %v, want %v", c.name, got, want)
		}
		for _, d := range got {
			if _, ok := policy.Destinations[d]; !ok {
				t.Errorf("%s: %q isn't a policy destination", c.name, d)
			}
		}
	}
}

// Every other destination in the policy is refused to every job, before its
// web rule is asked.
func TestEverythingElseIsRefused(t *testing.T) {
	r := Of(jobwire.ModeAgent, &jobweb.Web{Mode: jobweb.ModeFetch}, []byte(tinfoilJob))
	gate := r.Gate(jobweb.NewRule(&jobweb.Web{Mode: jobweb.ModeFetch}))
	allowed := map[string]bool{DestTinfoilChat: true, DestConvertFile: true, jobweb.DestSearch: true, jobweb.DestFetch: true}
	for dest := range policy.Destinations {
		if allowed[dest] {
			continue
		}
		_, err := gate(dest, []byte(`{}`))
		if !errors.Is(err, ErrOutOfReach) {
			t.Errorf("%s: got %v, want out of reach", dest, err)
		}
	}
	for _, dest := range []string{"openrouter.chat_completions", "openrouter_byok.chat_completions", "fount.feedback_report"} {
		_, err := gate(dest, nil)
		if err == nil || !strings.Contains(err.Error(), "reaches only tinfoil.chat_completions, tinfoil.convert_file, tinfoil.webfetch, tinfoil.websearch") {
			t.Errorf("%s: got %v", dest, err)
		}
	}
	if _, err := gate(DestTinfoilChat, []byte(`{}`)); err != nil {
		t.Errorf("the job's model: %v", err)
	}
	// In reach, the web rule still decides.
	if _, err := gate(jobweb.DestFetch, []byte(`{"params":{"arguments":{"urls":["https://b.example/"]}}}`)); !errors.Is(err, jobweb.ErrNotAllowed) {
		t.Errorf("an unseen page: got %v", err)
	}
	if _, err := Of(jobwire.ModeAgent, nil, []byte(`{"config":{"route":"openrouter"}}`)).Gate(jobweb.NewRule(nil))(DestTinfoilChat, nil); err == nil || !strings.Contains(err.Error(), "reaches nothing") {
		t.Errorf("an openrouter job: got %v", err)
	}
}
