package coordinator

import (
	"bytes"
	"mime"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	east "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// An email's HTML part is its markdown rendered, so an email client shows
// the formatting (email-reply-polish.md C1). Raw HTML in the markdown is
// left out, never passed through, and an image shows as its alt text: an
// email from an agent loads nothing from elsewhere. Every element carries
// its own style, since clients drop a <style> block (Gmail for non-Gmail
// accounts, some Outlooks, forwarded copies) but keep inline styles.

var emailMarkdown = goldmark.New(
	goldmark.WithExtensions(extension.GFM),
	goldmark.WithParserOptions(parser.WithASTTransformers(util.Prioritized(inlineStyles{}, 0))),
	goldmark.WithRendererOptions(
		html.WithHardWraps(),
		renderer.WithNodeRenderers(util.Prioritized(emailNodes{}, 0)),
	),
)

const (
	mono      = `Menlo,Consolas,'Courier New',monospace`
	lineColor = "#d0d7de"
	cellStyle = "border:1px solid " + lineColor + ";padding:6px 10px;text-align:left;vertical-align:top"
	preStyle  = "font-family:" + mono + ";font-size:13px;line-height:1.45;background:#f6f8fa;padding:10px 12px;border-radius:6px;overflow-x:auto;margin:0 0 12px;white-space:pre"
)

// styles is each element's inline style, by the AST node that renders it.
// A heading's is by level.
var styles = map[ast.NodeKind]string{
	ast.KindParagraph:     "margin:0 0 12px",
	ast.KindList:          "margin:0 0 12px;padding-left:24px",
	ast.KindListItem:      "margin:2px 0",
	ast.KindBlockquote:    "margin:0 0 12px;padding:0 0 0 12px;border-left:3px solid " + lineColor + ";color:#59636e",
	ast.KindThematicBreak: "border:0;border-top:1px solid " + lineColor + ";margin:16px 0",
	ast.KindLink:          "color:#0969da",
	ast.KindAutoLink:      "color:#0969da",
	ast.KindCodeSpan:      "font-family:" + mono + ";font-size:13px;background:#eff1f3;padding:1px 4px;border-radius:4px",
	east.KindTable:        "border-collapse:collapse;margin:0 0 12px;font-size:14px",
	east.KindTableCell:    cellStyle,
}

var headingStyles = [...]string{
	1: "font-size:20px;font-weight:600;line-height:1.3;margin:20px 0 8px",
	2: "font-size:17px;font-weight:600;line-height:1.3;margin:18px 0 8px",
	3: "font-size:15px;font-weight:600;line-height:1.3;margin:16px 0 6px",
}

const htmlHead = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="margin:0;padding:0">
<div style="max-width:640px;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.6;color:#1f2328">
`

const htmlTail = "</div>\n</body></html>\n"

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

// inlineStyles sets each node's style attribute from styles.
type inlineStyles struct{}

func (inlineStyles) Transform(doc *ast.Document, _ text.Reader, _ parser.Context) {
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		style := styles[n.Kind()]
		if h, ok := n.(*ast.Heading); ok {
			style = headingStyles[min(h.Level, len(headingStyles)-1)]
		}
		if c, ok := n.(*east.TableCell); ok && c.Parent().Kind() == east.KindTableHeader {
			style = cellStyle + ";background:#f6f8fa;font-weight:600"
		}
		if style != "" {
			n.SetAttributeString("style", []byte(style))
		}
		return ast.WalkContinue, nil
	})
}

// emailNodes renders an image as its alt text, which are its children, and
// a code block as a styled <pre>, which goldmark gives no attributes.
type emailNodes struct{}

func (emailNodes) RegisterFuncs(r renderer.NodeRendererFuncRegisterer) {
	r.Register(ast.KindImage, func(util.BufWriter, []byte, ast.Node, bool) (ast.WalkStatus, error) {
		return ast.WalkContinue, nil
	})
	r.Register(ast.KindFencedCodeBlock, codeBlock)
	r.Register(ast.KindCodeBlock, codeBlock)
}

func codeBlock(w util.BufWriter, source []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	_, _ = w.WriteString(`<pre style="` + preStyle + `"><code>`)
	lines := n.Lines()
	for i := range lines.Len() {
		line := lines.At(i)
		html.DefaultWriter.RawWrite(w, line.Value(source))
	}
	_, _ = w.WriteString("</code></pre>\n")
	return ast.WalkSkipChildren, nil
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
