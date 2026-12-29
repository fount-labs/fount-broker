package coordinator

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestStripCitationsLeavesTheProse(t *testing.T) {
	for in, want := range map[string]string{
		"It's **2** [[message.md?lines=44-52]].":      "It's **2**.",
		"It's 2 [[message.md]]\nNext":                 "It's 2\nNext",
		"Two of [[a.pdf]] invoices":                   "Two of invoices",
		"See [[q3.pdf?page=4|the Q3 report]] for it.": "See the Q3 report for it.",
		"Chart: ![[chart.png]]":                       "Chart:",
		"Twice [[a.md]][[b.md]], once 【【c.md】】.":      "Twice, once.",
		"Kept [[]] and [[ / ]] and [[open":            "Kept [[]] and [[ / ]] and [[open",
		"Across [[a\nb]] lines":                       "Across [[a\nb]] lines",
	} {
		if got := stripCitations(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

// parts is msg's leaf parts in order, as content type and decoded body.
func parts(t *testing.T, raw []byte) [][2]string {
	t.Helper()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var out [][2]string
	var walk func(ctype string, body io.Reader)
	walk = func(ctype string, body io.Reader) {
		media, params, err := mime.ParseMediaType(ctype)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(media, "multipart/") {
			b, _ := io.ReadAll(body)
			out = append(out, [2]string{media, string(b)})
			return
		}
		out = append(out, [2]string{media, ""})
		r := multipart.NewReader(body, params["boundary"])
		for {
			p, err := r.NextPart()
			if err == io.EOF {
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			walk(p.Header.Get("Content-Type"), p)
		}
	}
	walk(msg.Header.Get("Content-Type"), msg.Body)
	return out
}

func TestAnEmailIsPlainAndHTMLThenItsFiles(t *testing.T) {
	text := renderBody("| a | b |\n|---|---|\n| 1 | 2 |\n\nDone [[x.md]]. <script>alert(1)</script> ![logo](https://example.com/t.png)\n")
	raw, err := buildMessage(outgoing{
		From: "a@dev.fountbox.com", To: []string{"o@example.com"}, Subject: "Re: x", Date: time.Unix(0, 0),
		MessageID: "<m@dev.fountbox.com>", Text: text,
		Files: []outFile{{Name: "total.xlsx", Data: []byte("pk")}, {Name: "total.md", Data: []byte("# t")}},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := parts(t, raw)
	var types []string
	for _, p := range got {
		types = append(types, p[0])
	}
	want := "multipart/mixed multipart/alternative text/plain text/html " +
		"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet text/markdown"
	if strings.Join(types, " ") != want {
		t.Fatalf("parts %v", types)
	}
	plain, html := got[2][1], got[3][1]
	if !strings.Contains(plain, "| 1 | 2 |") || !strings.Contains(plain, "Done.") || strings.Contains(plain, "Attached") {
		t.Errorf("plain part %q", plain)
	}
	for _, s := range []string{"<table ", ">1</td>", "Done.", "logo"} {
		if !strings.Contains(html, s) {
			t.Errorf("html part has no %q:\n%s", s, html)
		}
	}
	for _, s := range []string{"<script", "<img", "example.com/t.png", "[1]", "Sources"} {
		if strings.Contains(html, s) {
			t.Errorf("the html part has %q:\n%s", s, html)
		}
	}
	for _, s := range []string{"[1]", "Sources", "x.md"} {
		if strings.Contains(plain, s) {
			t.Errorf("the plain part has %q:\n%s", s, plain)
		}
	}
}

func TestEveryElementOfAnEmailCarriesItsOwnStyle(t *testing.T) {
	md := "# Title\n\nText with `code` and a [link](https://example.com).\n\n" +
		"- one\n- two\n\n1. first\n\n> quoted\n\n```\nx := \"a\" < b\n```\n\n---\n\n| a | b |\n|---|--:|\n| 1 | 2 |\n"
	out := emailHTML(md)
	if strings.Contains(out, "<style") {
		t.Errorf("a <style> block, which clients drop:\n%s", out)
	}
	for _, tag := range []string{"<h1", "<p", "<code", "<a", "<ul", "<ol", "<li", "<blockquote", "<pre", "<hr", "<table", "<th", "<td"} {
		for _, rest := range strings.Split(out, tag)[1:] {
			if rest[0] != ' ' && rest[0] != '>' && rest[0] != '/' {
				continue // a longer tag, <pre> for <p>
			}
			open := rest[:strings.IndexByte(rest, '>')]
			if !strings.Contains(open, ` style="`) && !(tag == "<code" && strings.HasPrefix(rest, ">x :=")) {
				t.Errorf("%s with no style: %s%s>", tag, tag, open)
			}
		}
	}
	for _, s := range []string{`text-align:right">2</td>`, "x := &quot;a&quot; &lt; b"} {
		if !strings.Contains(out, s) {
			t.Errorf("no %q:\n%s", s, out)
		}
	}
	// A quote inside a style ends the attribute early; the style is each tag's last attribute.
	for _, attr := range strings.Split(out, ` style="`)[1:] {
		if end := strings.IndexByte(attr, '"'); attr[end+1] != '>' {
			t.Errorf("a broken style attribute: %.80s", attr)
		}
	}
}

func TestAnEmailWithNoFilesIsAlternativeAtTheTop(t *testing.T) {
	raw, err := buildMessage(outgoing{
		From: "a@dev.fountbox.com", To: []string{"o@example.com"}, Subject: "x", Date: time.Unix(0, 0),
		MessageID: "<m@dev.fountbox.com>", Text: "Done.\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	got := parts(t, raw)
	if len(got) != 3 || got[0][0] != "multipart/alternative" || got[1] != [2]string{"text/plain", "Done.\r\n"} || got[2][0] != "text/html" {
		t.Fatalf("parts %q", got)
	}
}

func TestFromCarriesTheAgentsName(t *testing.T) {
	for address, want := range map[string]string{
		"research.dev@dev.fountbox.com":           `"Research" <research.dev@dev.fountbox.com>`,
		"accounts-payable.smith@fountbox.com":     `"Accounts Payable" <accounts-payable.smith@fountbox.com>`,
		"e2e-mailf-6b185101.dev@dev.fountbox.com": `"E2e Mailf 6b185101" <e2e-mailf-6b185101.dev@dev.fountbox.com>`,
		"tax-helper@fountbox.com":                 `"Tax Helper" <tax-helper@fountbox.com>`,
		"smith@fountbox.com":                      `"Smith" <smith@fountbox.com>`,
		".dev@dev.fountbox.com":                   ".dev@dev.fountbox.com",
		"-@fountbox.com":                          "-@fountbox.com",
	} {
		if got := fromHeader(address); got != want {
			t.Errorf("%s: got %s, want %s", address, got, want)
		}
	}
}

func TestOnlyAnEmailOnAThreadIsAutoReplied(t *testing.T) {
	for _, replied := range []bool{true, false} {
		raw, err := buildMessage(outgoing{
			From: "research.dev@dev.fountbox.com", To: []string{"o@example.com"}, Subject: "x", Date: time.Unix(0, 0),
			MessageID: "<m@dev.fountbox.com>", Text: "Done.\n", AutoReplied: replied,
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		want := map[bool]string{true: "auto-replied", false: ""}[replied]
		if got := msg.Header.Get("Auto-Submitted"); got != want {
			t.Errorf("AutoReplied %v: Auto-Submitted %q", replied, got)
		}
		if from := msg.Header.Get("From"); from != `"Research" <research.dev@dev.fountbox.com>` {
			t.Errorf("From %q", from)
		}
	}
}
