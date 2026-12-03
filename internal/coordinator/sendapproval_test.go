package coordinator

import (
	"bytes"
	"context"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// draftNoticesTo is the Message-IDs of the held-draft notices delivered to
// address.
func (f *fakeSendEdge) draftNoticesTo(address string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for id, raw := range f.raw {
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil || !strings.Contains(m.Header.Get("To"), address) {
			continue
		}
		if body := decodedBody(f.t, m); strings.Contains(body, "is waiting for review") {
			out = append(out, id)
		}
	}
	return out
}

func decodedBody(t *testing.T, m *mail.Message) string {
	t.Helper()
	var r io.Reader = m.Body
	if strings.EqualFold(m.Header.Get("Content-Transfer-Encoding"), "quoted-printable") {
		r = quotedprintable.NewReader(m.Body)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(data), "\r\n", "\n")
}

func (f *fakeSendEdge) message(t *testing.T, id string) (*mail.Message, string) {
	t.Helper()
	f.mu.Lock()
	raw := f.raw[id]
	f.mu.Unlock()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	return m, decodedBody(t, m)
}

// quietPass is a pass that sweeps nothing: it reads only the mailboxes the
// changes feed or a kick named.
func (r *mailRig) quietPass() {
	r.t.Helper()
	r.c.mail.mu.Lock()
	r.c.mail.lastSweep = time.Now()
	r.c.mail.mu.Unlock()
	r.c.mailPass(context.Background(), time.Now())
}
