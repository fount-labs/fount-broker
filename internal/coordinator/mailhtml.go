package coordinator

import (
	"bytes"
	"mime"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/util"
)

// An email's HTML part is its markdown rendered, so an email client shows
// the formatting (email-reply-polish.md C1). Raw HTML in the markdown is
// left out, never passed through, and an image shows as its alt text: an
// email from an agent loads nothing from elsewhere.

var emailMarkdown = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithRendererOptions(
		html.WithHardWraps(),
		renderer.WithNodeRenderers(util.Prioritized(altTextImages{}, 0)),
	),
)

const htmlHead = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><style>
body{font-family:-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;font-size:14px;line-height:1.5}
table{border-collapse:collapse}th,td{border:1px solid #d0d7de;padding:4px 8px;text-align:left}
code{font-family:Menlo,Consolas,monospace;background:#f3f4f6;padding:0 2px}
pre{background:#f3f4f6;padding:8px;overflow-x:auto}pre code{padding:0}
</style></head><body>
`

const htmlTail = "</body></html>\n"

// emailHTML is text, an email's markdown, as an HTML document.
func emailHTML(text string) string {
	var b bytes.Buffer
	b.WriteString(htmlHead)
	if err := emailMarkdown.Convert([]byte(text), &b); err != nil {
		// Convert fails only on a failed write, which a buffer can't have.
		panic("goldmark: " + err.Error())
	}
	b.WriteString(htmlTail)
	return b.String()
}

// altTextImages renders an image as its alt text, which are its children.
type altTextImages struct{}

func (altTextImages) RegisterFuncs(r renderer.NodeRendererFuncRegisterer) {
	r.Register(ast.KindImage, func(util.BufWriter, []byte, ast.Node, bool) (ast.WalkStatus, error) {
		return ast.WalkContinue, nil
	})
}

// The types of the files agents send, so an attachment's Content-Type
// doesn't depend on the image's MIME table, which distroless lacks.
func init() {
	for ext, ctype := range map[string]string{
		".csv":  "text/csv",
		".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		".jpeg": "image/jpeg",
		".jpg":  "image/jpeg",
		".json": "application/json",
		".md":   "text/markdown",
		".pdf":  "application/pdf",
		".png":  "image/png",
		".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
		".txt":  "text/plain",
		".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
		".zip":  "application/zip",
	} {
		if err := mime.AddExtensionType(ext, ctype); err != nil {
			panic("mime: " + err.Error())
		}
	}
}
