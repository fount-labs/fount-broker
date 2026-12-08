package coordinator

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A worker email's bytes: the agent's markdown as a plain-text part and as
// an HTML part rendered from it (mailhtml.go), with citations taken out, and
// the files the email carries. You work with an agent from your email alone,
// so there's no link into Fount (email-only-agents.md C6) and nothing to
// cite: the owner can't open the agent's working files
// (email-reply-polish.md C3). The bytes are built once, when a draft or
// notice is made, and kept; a send posts exactly them (decision 14).

const (
	// maxRecipients is message.rs's MAX_RECIPIENTS.
	maxRecipients = 10
	// maxAttachmentBytes is message.rs's MAX_ATTACHMENT_BYTES: what fits a
	// 25 MiB message once base64 has grown it.
	maxAttachmentBytes = 19 << 20
	maxMessageBytes    = 25 << 20
	maxReferences      = 128
)

// outgoing is one email to build.
type outgoing struct {
	From       string
	To         []string
	Subject    string
	Date       time.Time
	MessageID  string // with its angle brackets
	InReplyTo  string // with its angle brackets, or empty
	References []string
	Text       string
	Files      []outFile
	// PlainOnly leaves the HTML part out: the edge takes an invite only as
	// one text/plain part.
	PlainOnly bool
	// AutoReplied marks an email that answers an owner's email
	// (Auto-Submitted: auto-replied, RFC 3834). The edge adds
	// auto-generated to the rest.
	AutoReplied bool
}

type outFile struct {
	Name string
	Data []byte
}

// recipients is to lowercased, trimmed and without repeats, or an error for
// none, too many, or one at the worker's own mail domain.
func recipients(to []string, workerDomain string) ([]string, error) {
	var out []string
	for _, a := range to {
		addr, err := mailAddress(a)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(domainOf(addr), workerDomain) {
			return nil, refusal{code: CodeFountboxAddress}
		}
		if !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	switch {
	case len(out) == 0:
		return nil, fmt.Errorf("%w: an email needs a recipient", ErrInvalid)
	case len(out) > maxRecipients:
		return nil, fmt.Errorf("%w: at most %d recipients", ErrInvalid, maxRecipients)
	}
	return out, nil
}

// buildMessage is o as RFC 5322 bytes with CRLF line ends.
func buildMessage(o outgoing) ([]byte, error) {
	if len(o.Text) > maxNoteText+4096 {
		return nil, refusal{code: CodeTextTooLong}
	}
	total := 0
	for _, f := range o.Files {
		total += len(f.Data)
	}
	if total > maxAttachmentBytes {
		return nil, refusal{code: CodeAttachmentsTooLarge}
	}
	var b bytes.Buffer
	header := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	header("From", fromHeader(o.From))
	header("To", strings.Join(o.To, ", "))
	b.WriteString(subjectHeader(o.Subject))
	header("Date", o.Date.UTC().Format(time.RFC1123Z))
	header("Message-ID", o.MessageID)
	if o.InReplyTo != "" {
		header("In-Reply-To", o.InReplyTo)
	}
	if refs := o.References; len(refs) > 0 {
		if len(refs) > maxReferences {
			refs = append([]string{refs[0]}, refs[len(refs)-maxReferences+1:]...)
		}
		b.WriteString(fold("References", refs))
	}
	if o.AutoReplied {
		header("Auto-Submitted", "auto-replied")
	}
	header("MIME-Version", "1.0")
	text := strings.ReplaceAll(strings.ReplaceAll(o.Text, "\r\n", "\n"), "\r", "\n")
	sum := sha256.Sum256([]byte(o.MessageID))
	alternative := "fount-alt-" + hex.EncodeToString(sum[:12])
	if o.PlainOnly && len(o.Files) == 0 {
		writeTextPart(&b, text)
	} else if len(o.Files) == 0 {
		writeBodyParts(&b, alternative, text)
	} else {
		boundary := "fount-" + hex.EncodeToString(sum[:12])
		header("Content-Type", `multipart/mixed; boundary="`+boundary+`"`)
		b.WriteString("\r\n")
		b.WriteString("--" + boundary + "\r\n")
		writeBodyParts(&b, alternative, text)
		for _, f := range o.Files {
			b.WriteString("\r\n--" + boundary + "\r\n")
			writeFilePart(&b, f)
		}
		b.WriteString("\r\n--" + boundary + "--\r\n")
	}
	if b.Len() > maxMessageBytes {
		return nil, refusal{code: CodeAttachmentsTooLarge}
	}
	return b.Bytes(), nil
}

// fromHeader is address with the agent's label as its display name: a
// label.handle@ address's label, each word capitalised (email-reply-polish.md
// C7). The name is quoted printable ASCII, the one form the edge's From
// parser takes with a name; an address with no label, or a name outside that
// form, goes bare.
func fromHeader(address string) string {
	local, _, _ := strings.Cut(address, "@")
	dot := strings.LastIndexByte(local, '.')
	if dot <= 0 {
		return address
	}
	words := strings.FieldsFunc(local[:dot], func(r rune) bool { return r == '-' || r == '_' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	name := strings.Join(words, " ")
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c > 0x7e || strings.IndexByte(`"\()<>;:,`, c) >= 0 {
			return address
		}
	}
	return `"` + name + `" <` + address + ">"
}

// writeBodyParts is text as multipart/alternative: the markdown as written,
// then rendered as HTML, which a mail client shows by preference.
func writeBodyParts(b *bytes.Buffer, boundary, text string) {
	b.WriteString(`Content-Type: multipart/alternative; boundary="` + boundary + "\"\r\n\r\n")
	b.WriteString("--" + boundary + "\r\n")
	writeTextPart(b, text)
	b.WriteString("\r\n--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(b)
	w.Write([]byte(strings.ReplaceAll(emailHTML(text), "\n", "\r\n")))
	w.Close()
	b.WriteString("\r\n--" + boundary + "--\r\n")
}

func writeTextPart(b *bytes.Buffer, text string) {
	if plain7bit(text) {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n")
		b.WriteString(strings.ReplaceAll(text, "\n", "\r\n"))
		if !strings.HasSuffix(text, "\n") {
			b.WriteString("\r\n")
		}
		return
	}
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
	w := quotedprintable.NewWriter(b)
	w.Write([]byte(strings.ReplaceAll(text, "\n", "\r\n")))
	w.Close()
	b.WriteString("\r\n")
}

// plain7bit is text whose every line is at most 78 printable ASCII
// characters, which goes as it is.
func plain7bit(text string) bool {
	for line := range strings.SplitSeq(text, "\n") {
		if len(line) > 78 {
			return false
		}
		for i := 0; i < len(line); i++ {
			if c := line[i]; (c < 0x20 && c != '\t') || c > 0x7e {
				return false
			}
		}
		if strings.HasPrefix(line, "From ") || line == "." {
			return false
		}
	}
	return true
}

func writeFilePart(b *bytes.Buffer, f outFile) {
	ctype := mime.TypeByExtension(strings.ToLower(path.Ext(f.Name)))
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	if i := strings.Index(ctype, ";"); i >= 0 {
		ctype = ctype[:i]
	}
	b.WriteString("Content-Type: " + ctype + "\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("Content-Disposition: attachment; " + filenameParam(f.Name) + "\r\n\r\n")
	enc := base64.StdEncoding.EncodeToString(f.Data)
	for len(enc) > 76 {
		b.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc + "\r\n")
	}
}

// filenameParam is filename="…" for a plain ASCII name, else RFC 2231's
// filename*=UTF-8”….
func filenameParam(name string) string {
	ascii := true
	for i := 0; i < len(name); i++ {
		if c := name[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			ascii = false
		}
	}
	if ascii {
		return `filename="` + name + `"`
	}
	return "filename*=UTF-8''" + strings.ReplaceAll(url.PathEscape(name), "+", "%2B")
}

// subjectHeader is the Subject line: ASCII folded at 78, anything else as
// RFC 2047 base64 words of at most 39 bytes each.
func subjectHeader(subject string) string {
	subject = strings.Join(strings.Fields(subject), " ")
	ascii := true
	for i := 0; i < len(subject); i++ {
		if subject[i] < 0x20 || subject[i] > 0x7e {
			ascii = false
		}
	}
	if ascii {
		return fold("Subject", strings.Fields(subject))
	}
	var words []string
	for rest := subject; rest != ""; {
		n := 0
		for n < len(rest) {
			_, size := utf8.DecodeRuneInString(rest[n:])
			if n+size > 39 {
				break
			}
			n += size
		}
		words = append(words, "=?UTF-8?B?"+base64.StdEncoding.EncodeToString([]byte(rest[:n]))+"?=")
		rest = rest[n:]
	}
	return fold("Subject", words)
}

// fold writes name: words, breaking lines before 78 characters.
func fold(name string, words []string) string {
	var b strings.Builder
	line := name + ":"
	b.WriteString(line)
	n := len(line)
	for _, w := range words {
		if n+1+len(w) > 78 && n > len(name)+1 {
			b.WriteString("\r\n")
			n = 0
		}
		b.WriteString(" " + w)
		n += 1 + len(w)
	}
	b.WriteString("\r\n")
	return b.String()
}

// replySubject is "Re: " and the subject it answers, once.
func replySubject(subject string) string {
	subject = strings.Join(strings.Fields(subject), " ")
	if len(subject) >= 3 && strings.EqualFold(subject[:3], "re:") {
		return subject
	}
	return "Re: " + subject
}

// renderBody is the agent's markdown as the email's text, with its
// citations taken out, and the files carried listed by the names they're
// sent under, nothing more (email-only-agents.md C10).
func renderBody(markdown string, attached []string) string {
	sections := []string{strings.TrimRight(stripCitations(markdown), " \t\n")}
	if len(attached) > 0 {
		lines := []string{"Attached"}
		for _, name := range attached {
			lines = append(lines, "- "+name)
		}
		sections = append(sections, strings.Join(lines, "\n"))
	}
	return strings.Join(sections, "\n\n") + "\n"
}

// stripCitations takes each citation [[path?query]] out of markdown, with
// the space before it when nothing but punctuation follows; one with an
// alias, [[path|alias]], becomes its alias. Embeds (![[…]]) go too. One with
// no file name stays as written. It doesn't skip code spans.
func stripCitations(markdown string) string {
	markdown = strings.NewReplacer("【【", "[[", "】】", "]]").Replace(markdown)
	var out strings.Builder
	i := 0
	for {
		found := strings.Index(markdown[i:], "[[")
		if found < 0 {
			break
		}
		start := i + found
		end := strings.Index(markdown[start+2:], "]]")
		if end < 0 || strings.Contains(markdown[start+2:start+2+end], "\n") {
			out.WriteString(markdown[i : start+2])
			i = start + 2
			continue
		}
		end += start + 2
		content := strings.TrimSpace(markdown[start+2 : end])
		reference, alias, _ := strings.Cut(content, "|")
		p, _, _ := strings.Cut(reference, "?")
		p = strings.TrimRight(strings.TrimSpace(p), "/")
		if strings.TrimSpace(p[strings.LastIndexByte(p, '/')+1:]) == "" {
			out.WriteString(markdown[i : end+2])
			i = end + 2
			continue
		}
		before := strings.TrimSuffix(markdown[i:start], "!")
		embed := len(before) < start-i
		alias = strings.TrimSpace(alias)
		if alias != "" && !embed {
			out.WriteString(before + alias)
		} else {
			next, _ := utf8.DecodeRuneInString(markdown[end+2:])
			if next == utf8.RuneError || unicode.IsSpace(next) || unicode.IsPunct(next) {
				before = strings.TrimRight(before, " \t")
			}
			out.WriteString(before)
		}
		i = end + 2
	}
	out.WriteString(markdown[i:])
	return out.String()
}

// Message-IDs (decision 14) are fm.<26>.<token>@<domain>, the shape the reply
// token is read from (internal/mail replytoken.go). The 26 characters are
// derived, not drawn: an HMAC under a key from the wrapping key, which only
// the coordinator holds (decision 25), over what the email is, so a retry
// rebuilds the same ID and a member holding the worker's DEK can't mint one.
const (
	messageIDInfo = "fount-coordinator/message-id/v1"
)

var crockford = base32.NewEncoding("0123456789abcdefghjkmnpqrstvwxyz").WithPadding(base32.NoPadding)

// derivedPart is 26 Crockford base32 characters, 130 bits of
// HMAC-SHA256(HKDF(wrapping key, info), parts joined by NUL).
func (c *Coordinator) derivedPart(info string, parts ...string) string {
	key, err := hkdf.Key(sha256.New, c.cfg.Key[:], nil, info, 32)
	if err != nil {
		panic("hkdf: " + err.Error())
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(strings.Join(parts, "\x00")))
	return crockford.EncodeToString(m.Sum(nil)[:17])[:26]
}

// messageID is the Message-ID for what parts name, carrying the thread's
// reply token.
func messageID(part, token, domain string) string {
	return "<fm." + part + "." + token + "@" + domain + ">"
}

// angled is a Message-ID in its angle brackets, or empty.
func angled(id string) string {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, " \t\r\n") {
		return ""
	}
	if !strings.HasPrefix(id, "<") {
		id = "<" + strings.TrimSuffix(id, ">") + ">"
	}
	return id
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func cutLast(s, sep string) (string, string, bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}
