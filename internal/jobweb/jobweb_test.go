package jobweb

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestKeyNormalizesOnlyWhatTheSiteNeverSees(t *testing.T) {
	cases := map[string]string{
		"https://example.com":                 "https://example.com/",
		"HTTP://WWW.Example.COM./a?b=1#frag":  "https://example.com/a?b=1",
		"https://example.com:443/x":           "https://example.com/x",
		"https://example.com:8443/x":          "https://example.com:8443/x",
		"https://example.com?q=1":             "https://example.com/?q=1",
		"https://www.www.example.com/":        "https://example.com/",
		"https://example.com/A/../B?Q=Secret": "https://example.com/A/../B?Q=Secret",
		"https://user:pw@example.com/":        "",
		"ftp://example.com/":                  "",
		"https://exämple.com/":                "",
		"https://example.com/a b":             "",
		"example.com":                         "",
		"javascript:alert(1)":                 "",
	}
	for in, want := range cases {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
		if want != "" && Key(want) != want {
			t.Errorf("Key isn't idempotent on %q", want)
		}
	}
}

func TestInTextReadsWhatAMemberWrote(t *testing.T) {
	got := InText("See https://sec.gov/rules/x?id=7, and example.org.", "(also www.example.org) and https://sec.gov/rules/x?id=7#top")
	want := []string{"https://sec.gov/rules/x?id=7", "https://example.org/"}
	if !slices.Equal(got, want) {
		t.Fatalf("InText = %q, want %q", got, want)
	}
}

func fetchBody(urls ...string) []byte {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "fetch", "arguments": map[string]any{"urls": urls}},
	})
	return b
}

const searchReplyJSON = `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"results":[{"title":"A","url":"https://www.found.example/page?x=1","content":"…"}],"pii_checked":true}}}`

func TestOffRefusesBoth(t *testing.T) {
	for _, r := range []*Rule{NewRule(nil), NewRule(&Web{Mode: ModeOff})} {
		if _, err := r.Gate(DestSearch, nil); !errors.Is(err, ErrWebOff) {
			t.Fatalf("search: %v", err)
		}
		if _, err := r.Gate(DestFetch, fetchBody("https://example.com/")); !errors.Is(err, ErrWebOff) {
			t.Fatalf("fetch: %v", err)
		}
		if _, err := r.Gate("tinfoil.chat_completions", nil); err != nil {
			t.Fatalf("inference refused: %v", err)
		}
	}
}

func TestSearchOnlyRefusesFetch(t *testing.T) {
	r := NewRule(&Web{Mode: ModeSearch})
	if _, err := r.Gate(DestSearch, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Gate(DestFetch, fetchBody("https://example.com/")); !errors.Is(err, ErrFetchOff) {
		t.Fatalf("fetch: %v", err)
	}
}

func TestFetchRunsOnlyForPagesSeenOrAllowed(t *testing.T) {
	r := NewRule(&Web{Mode: ModeFetch, URLs: []string{"https://typed.example/a"}})
	if _, err := r.Gate(DestFetch, fetchBody("https://typed.example/a")); err != nil {
		t.Fatalf("a typed page: %v", err)
	}
	if _, err := r.Gate(DestFetch, fetchBody("https://typed.example/a?leak=secret")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("same host, another page: %v", err)
	}
	if _, err := r.Gate(DestFetch, fetchBody("https://found.example/page?x=1")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("before the search: %v", err)
	}
	observe, err := r.Gate(DestSearch, nil)
	if err != nil || observe == nil {
		t.Fatalf("search: %v", err)
	}
	observe([]byte(searchReplyJSON))
	if _, err := r.Gate(DestFetch, fetchBody("https://found.example/page?x=1")); err != nil {
		t.Fatalf("a search result: %v", err)
	}
	if _, err := r.Gate(DestFetch, fetchBody("https://found.example/page?x=1", "https://evil.example/")); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("one unseen URL among seen ones: %v", err)
	}
	if _, err := r.Gate(DestFetch, []byte(`{"params":{"arguments":{"urls":[]}}}`)); err == nil {
		t.Fatal("a fetch of nothing")
	}
}

func TestResultURLsReadsJSONAndSSE(t *testing.T) {
	sse := "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"{\\\"results\\\":[{\\\"url\\\":\\\"https://a.example/\\\"},{\\\"url\\\":\\\"https://b.example/x\\\"}]}\"}]}}\r\n\r\n"
	if got := ResultURLs([]byte(sse)); !slices.Equal(got, []string{"https://a.example/", "https://b.example/x"}) {
		t.Fatalf("SSE: %q", got)
	}
	if got := ResultURLs([]byte(searchReplyJSON)); !slices.Equal(got, []string{"https://www.found.example/page?x=1"}) {
		t.Fatalf("JSON: %q", got)
	}
	if got := ResultURLs([]byte("not json")); len(got) != 0 {
		t.Fatalf("garbage: %q", got)
	}
}

func TestCheckRefusesARuleOutOfRange(t *testing.T) {
	bad := []Web{
		{Mode: "all"},
		{Mode: ModeSearch, URLs: []string{"https://a.example/"}},
		{Mode: ModeFetch, URLs: []string{"https://WWW.a.example/"}},
		{Mode: ModeFetch, URLs: []string{"https://a.example/" + strings.Repeat("x", MaxURLBytes)}},
	}
	for _, w := range bad {
		if w.Check() == nil {
			t.Errorf("%+v passed", w)
		}
	}
	// A rule out of range is Off, never wider.
	if _, err := NewRule(&Web{Mode: ModeFetch, URLs: []string{"nope"}}).Gate(DestSearch, nil); !errors.Is(err, ErrWebOff) {
		t.Fatalf("got %v", err)
	}
}
