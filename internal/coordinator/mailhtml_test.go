package coordinator

import (
	"regexp"
	"strings"
	"testing"
)

// body is emailHTML(md) without its document and styles, on one line.
func body(md string) string {
	out := emailHTML(md)
	out = out[len(htmlHead) : len(out)-len(htmlTail)]
	out = regexp.MustCompile(` style="[^"]*"`).ReplaceAllString(out, "")
	return strings.ReplaceAll(strings.TrimSpace(out), "\n", "")
}

func TestMarkdownWrittenByAccidentShowsAsWritten(t *testing.T) {
	for _, c := range []struct{ md, want string }{
		{"4.", "<p>4.</p>"},
		{"1)", "<p>1)</p>"},
		{"-\n-", "<p>-<br>-</p>"},
		{"4.\nThat's it.", "<p>4.</p><p>That's it.</p>"},
		{"Thanks,\n--\nTest", "<p>Thanks,<br>--<br>Test</p>"},
		{"Done\n===", "<p>Done<br>===</p>"},
		{"Total\n---", "<p>Total</p><hr>"},
		{"press <Enter> to continue", "<p>press &lt;Enter&gt; to continue</p>"},
		{"ask <John Smith>", "<p>ask &lt;John Smith&gt;</p>"},
		{"<div>\nhi & bye\n</div>", "<p>&lt;div&gt;<br>hi &amp; bye<br>&lt;/div&gt;</p>"},
		{"<!-- note -->", "<p>&lt;!-- note --&gt;</p>"},
		{"Hi\n\n    12 High St\n\nBye", "<p>Hi</p><p>12 High St</p><p>Bye</p>"},
		{"- [ ] call bank\n- [x] send invoice", "<ul><li>☐ call bank</li><li>☑ send invoice</li></ul>"},
	} {
		if got := body(c.md); got != c.want {
			t.Errorf("%q:\n got %s\nwant %s", c.md, got, c.want)
		}
	}
}

func TestMarkdownWrittenOnPurposeStillFormats(t *testing.T) {
	for _, c := range []struct{ md, want string }{
		{"- a\n- b", "<ul><li>a</li><li>b</li></ul>"},
		{"- a\n-", "<ul><li>a</li><li></li></ul>"},
		{"# Title", "<h1>Title</h1>"},
		{"a | b\n--|--\n1 | 2", "<table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>"},
		{"```\nx < y\n```", "<pre><code>x &lt; y</code></pre>"},
		{"<https://example.com>", `<p><a href="https://example.com">https://example.com</a></p>`},
	} {
		if got := body(c.md); got != c.want {
			t.Errorf("%q:\n got %s\nwant %s", c.md, got, c.want)
		}
	}
}
