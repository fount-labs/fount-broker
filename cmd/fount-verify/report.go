package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

type status string

const (
	pass status = "PASS"
	fail status = "FAIL"
	// warn is printed and counted but doesn't fail the run: something to act
	// on soon, such as a freshness witness about to lapse.
	warn status = "WARN"
	// trusted is a hop that isn't attested, with what it sees.
	trusted status = "...."
	// limit is something the verifier can't show, said where it applies.
	limit status = "NOTE"
)

type section string

const (
	secEnclaves section = "ENCLAVES"
	secConfig   section = "CONFIG"
	secLinks    section = "LINKS"
	secTrusted  section = "TRUSTED (not attested; what each one sees)"
)

var sections = []section{secEnclaves, secConfig, secLinks, secTrusted}

type result struct {
	Section section `json:"section"`
	Status  status  `json:"status"`
	Subject string  `json:"subject"`
	Detail  string  `json:"detail"`
}

type report struct {
	Verifier string   `json:"verifier"`
	Manifest string   `json:"manifest"`
	Results  []result `json:"results"`
}

func (r *report) add(sec section, st status, subject, format string, args ...any) {
	r.Results = append(r.Results, result{Section: sec, Status: st, Subject: subject, Detail: fmt.Sprintf(format, args...)})
}

// check adds a PASS when err is nil and a FAIL with err otherwise.
func (r *report) check(sec section, subject, ok string, err error) {
	if err != nil {
		r.add(sec, fail, subject, "%v", err)
		return
	}
	r.add(sec, pass, subject, "%s", ok)
}

// keep drops every result for which want is false, so a run can print one
// part of the report; the exit code then follows what's printed.
func (r *report) keep(want func(result) bool) {
	kept := r.Results[:0]
	for _, res := range r.Results {
		if want(res) {
			kept = append(kept, res)
		}
	}
	r.Results = kept
}

func (r *report) count(st status) int {
	n := 0
	for _, res := range r.Results {
		if res.Status == st {
			n++
		}
	}
	return n
}

func (r *report) failed() bool { return r.count(fail) > 0 }

func (r *report) writeText(w io.Writer) {
	fmt.Fprintf(w, "%s   manifest %s\n", r.Verifier, r.Manifest)
	for _, sec := range sections {
		var lines []result
		for _, res := range r.Results {
			if res.Section == sec {
				lines = append(lines, res)
			}
		}
		if len(lines) == 0 {
			continue
		}
		width := 0
		for _, res := range lines {
			width = max(width, len(res.Subject))
		}
		fmt.Fprintf(w, "\n%s\n", sec)
		for _, res := range lines {
			fmt.Fprintf(w, "  %-4s  %-*s  %s\n", res.Status, width, res.Subject, indent(res.Detail, 10+width))
		}
	}
	fmt.Fprintf(w, "\n%d PASS  %d FAIL  %d WARN  %d TRUSTED  %d NOTE\n",
		r.count(pass), r.count(fail), r.count(warn), r.count(trusted), r.count(limit))
}

func indent(s string, n int) string {
	return strings.ReplaceAll(s, "\n", "\n"+strings.Repeat(" ", n))
}

func (r *report) writeJSON(w io.Writer) error {
	out := struct {
		*report
		Pass    int  `json:"pass"`
		Fail    int  `json:"fail"`
		Warn    int  `json:"warn"`
		Trusted int  `json:"trusted"`
		OK      bool `json:"ok"`
	}{r, r.count(pass), r.count(fail), r.count(warn), r.count(trusted), !r.failed()}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
