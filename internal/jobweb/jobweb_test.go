package jobweb

import (
	"encoding/json"
	"errors"
	"testing"
)

const fetchBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch","arguments":{"urls":["https://example.com/"]}}}`

func TestOffRefusesSearch(t *testing.T) {
	for _, r := range []*Rule{NewRule(nil), NewRule(&Web{Mode: ModeOff}), NewRule(&Web{Mode: "all"})} {
		if _, err := r.Gate(DestSearch, nil); !errors.Is(err, ErrWebOff) {
			t.Fatalf("search: %v", err)
		}
		if _, err := r.Gate("tinfoil.chat_completions", nil); err != nil {
			t.Fatalf("inference refused: %v", err)
		}
	}
}

func TestSearchRuns(t *testing.T) {
	if _, err := NewRule(&Web{Mode: ModeSearch}).Gate(DestSearch, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEveryJobIsRefusedAFetch(t *testing.T) {
	for _, w := range []*Web{nil, {Mode: ModeOff}, {Mode: ModeSearch}} {
		if _, err := NewRule(w).Gate(DestFetch, []byte(fetchBody)); !errors.Is(err, ErrNoFetch) {
			t.Fatalf("%+v: fetch got %v", w, err)
		}
	}
}

// An older coordinator's rule, fetch with the pages members typed, reads as
// search, and its pages are dropped.
func TestAnOlderCoordinatorsFetchRuleIsSearch(t *testing.T) {
	var w Web
	if err := json.Unmarshal([]byte(`{"mode":"fetch","urls":["https://typed.example/"]}`), &w); err != nil {
		t.Fatal(err)
	}
	if w.Mode != ModeSearch || w.Check() != nil {
		t.Fatalf("got %+v", w)
	}
	if _, err := NewRule(&w).Gate(DestFetch, []byte(fetchBody)); !errors.Is(err, ErrNoFetch) {
		t.Fatalf("fetch: %v", err)
	}
	out, _ := json.Marshal(w)
	if string(out) != `{"mode":"search"}` {
		t.Fatalf("sent as %s", out)
	}
}

func TestCheckRefusesAModeOutOfRange(t *testing.T) {
	for _, mode := range []string{"", "all", "fetch"} {
		if (&Web{Mode: mode}).Check() == nil {
			t.Errorf("%q passed", mode)
		}
	}
}
