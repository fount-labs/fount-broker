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
//
// Markdown that an agent writes by accident shows as the text it wrote:
// text in angle brackets ("press <Enter>") is text, a line of dashes under
// a line ("Thanks,\n--") makes it neither a heading nor a table, an indented
// line isn't code, and a list of only empty items ("4.") is its markers.

var emailMarkdown = goldmark.New(
	goldmark.WithParser(parser.NewParser(
		parser.WithBlockParsers(emailBlockParsers()...),
		parser.WithInlineParsers(parser.DefaultInlineParsers()...),
		parser.WithParagraphTransformers(parser.DefaultParagraphTransformers()...),
	)),
	goldmark.WithExtensions(extension.Linkify, pipeTables{}, extension.Strikethrough, extension.TaskList),
	goldmark.WithParserOptions(parser.WithASTTransformers(
		util.Prioritized(emptyLists{}, 100),
		util.Prioritized(inlineStyles{}, 0),
	)),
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

// emailBlockParsers is parser.DefaultBlockParsers without setext headings,
// so a heading is # only. An indented code block is parsed, so an indented
// line is kept, and rendered as text (emailNodes).
func emailBlockParsers() []util.PrioritizedValue {
	return []util.PrioritizedValue{
		util.Prioritized(parser.NewThematicBreakParser(), 200),
		util.Prioritized(parser.NewListParser(), 300),
		util.Prioritized(parser.NewListItemParser(), 400),
		util.Prioritized(parser.NewCodeBlockParser(), 500),
		util.Prioritized(parser.NewATXHeadingParser(), 600),
		util.Prioritized(parser.NewFencedCodeBlockParser(), 700),
		util.Prioritized(parser.NewBlockquoteParser(), 800),
		util.Prioritized(parser.NewHTMLBlockParser(), 900),
		util.Prioritized(parser.NewParagraphParser(), 1000),
	}
}

// pipeTables is GFM tables whose delimiter row has a pipe. GFM also takes
// "Thanks,\n--" as a table of one column.
type pipeTables struct{}

func (pipeTables) Extend(m goldmark.Markdown) {
	m.Parser().AddOptions(
		parser.WithParagraphTransformers(util.Prioritized(pipeTableParagraphs{extension.NewTableParagraphTransformer()}, 200)),
		parser.WithASTTransformers(util.Prioritized(extension.NewTableASTTransformer(), 0)),
	)
	m.Renderer().AddOptions(renderer.WithNodeRenderers(util.Prioritized(extension.NewTableHTMLRenderer(), 500)))
}

type pipeTableParagraphs struct{ parser.ParagraphTransformer }

func (t pipeTableParagraphs) Transform(n *ast.Paragraph, reader text.Reader, pc parser.Context) {
	source := reader.Source()
	lines := n.Lines()
	for i := 1; i < lines.Len(); i++ {
		line := lines.At(i)
		row := bytes.TrimSpace(line.Value(source))
		if len(row) > 0 && len(bytes.Trim(row, "-:")) == 0 {
			return // a delimiter row with no pipe, which goldmark would take first
		}
	}
	t.ParagraphTransformer.Transform(n, reader, pc)
}

// emptyLists makes a list whose items are all empty a paragraph of its
// markers, so "4." alone is "4.", not an empty list starting at 4.
type emptyLists struct{}

func (emptyLists) Transform(doc *ast.Document, reader text.Reader, _ parser.Context) {
	source := reader.Source()
	var lists []*ast.List
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if l, ok := n.(*ast.List); ok && entering && allEmpty(l) {
			lists = append(lists, l)
		}
		return ast.WalkContinue, nil
	})
	for _, l := range lists {
		p := ast.NewParagraph()
		for item := l.FirstChild(); item != nil; item = item.NextSibling() {
			start := item.Pos()
			end := len(source)
			if i := bytes.IndexByte(source[start:], '\n'); i >= 0 {
				end = start + i
			}
			line := text.NewSegment(start, end)
			t := ast.NewTextSegment(line.TrimRightSpace(source))
			t.SetSoftLineBreak(item.NextSibling() != nil)
			p.AppendChild(p, t)
		}
		l.Parent().ReplaceChild(l.Parent(), l, p)
	}
}

func allEmpty(l *ast.List) bool {
	for item := l.FirstChild(); item != nil; item = item.NextSibling() {
		if item.HasChildren() || item.Pos() < 0 {
			return false
		}
	}
	return true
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

// emailNodes renders an image as its alt text, which are its children, a
// fenced code block as a styled <pre>, which goldmark gives no attributes,
// raw HTML and an indented code block as the text they are, and a task's
// checkbox as a character, since clients drop form fields.
type emailNodes struct{}

func (emailNodes) RegisterFuncs(r renderer.NodeRendererFuncRegisterer) {
	r.Register(ast.KindImage, func(util.BufWriter, []byte, ast.Node, bool) (ast.WalkStatus, error) {
		return ast.WalkContinue, nil
	})
	r.Register(ast.KindFencedCodeBlock, codeBlock)
	r.Register(ast.KindCodeBlock, textBlock)
	r.Register(ast.KindRawHTML, rawHTML)
	r.Register(ast.KindHTMLBlock, textBlock)
	r.Register(east.KindTaskCheckBox, taskCheckBox)
}

func rawHTML(w util.BufWriter, source []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if entering {
		segments := n.(*ast.RawHTML).Segments
		for i := range segments.Len() {
			segment := segments.At(i)
			html.DefaultWriter.RawWrite(w, segment.Value(source))
		}
	}
	return ast.WalkSkipChildren, nil
}

// textBlock is a paragraph of a block's lines, as text.
func textBlock(w util.BufWriter, source []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if !entering {
		return ast.WalkContinue, nil
	}
	lines := n.Lines()
	var values [][]byte
	for i := range lines.Len() {
		line := lines.At(i)
		values = append(values, line.Value(source))
	}
	if b, ok := n.(*ast.HTMLBlock); ok && b.HasClosure() {
		values = append(values, b.ClosureLine.Value(source))
	}
	_, _ = w.WriteString(`<p style="` + styles[ast.KindParagraph] + `">`)
	for i, v := range values {
		if i > 0 {
			_, _ = w.WriteString("<br>\n")
		}
		html.DefaultWriter.RawWrite(w, bytes.TrimRight(v, " \t\r\n"))
	}
	_, _ = w.WriteString("</p>\n")
	return ast.WalkSkipChildren, nil
}

func taskCheckBox(w util.BufWriter, _ []byte, n ast.Node, entering bool) (ast.WalkStatus, error) {
	if entering {
		box := "☐ "
		if n.(*east.TaskCheckBox).IsChecked {
			box = "☑ "
		}
		_, _ = w.WriteString(box)
	}
	return ast.WalkContinue, nil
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
