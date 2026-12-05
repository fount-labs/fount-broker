package coordinator

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func startThreadWith(t *testing.T, c *Coordinator, device string, w Worker, opID, text string, files ...string) OpResult {
	t.Helper()
	raw, _ := json.Marshal(noteArgs{Text: text, Files: files})
	res, err := c.applyWorkerOp(device, w.ID, workerOpEnvelope{OpID: opID, Kind: "startThread", Args: raw})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func upload(t *testing.T, c *Coordinator, device string, w Worker, name, data string) string {
	t.Helper()
	p, err := c.Upload(device, w.ID, name, []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestANoteBringsItsFilesIntoTheThread(t *testing.T) {
	c, r, w := newThreadCoordinator(t, `{"model":"m"}`)
	// The job edits the lease where it is and saves a script beside it.
	r.act = func(ws string) {
		leases, _ := filepath.Glob(filepath.Join(ws, "threads", "*", "01 *", "attachments", "lease.docx"))
		for _, l := range leases {
			os.WriteFile(l, []byte("the lease, edited"), fileMode)
			os.WriteFile(filepath.Join(filepath.Dir(l), "redline.py"), []byte("print(1)"), fileMode)
		}
	}
	a := upload(t, c, anyDevice, w, "lease.docx", "the lease")
	b := upload(t, c, anyDevice, w, "lease.docx", "another lease")
	if !strings.HasPrefix(a, "uploads/up_") || !strings.HasSuffix(a, "/lease.docx") {
		t.Fatalf("upload path %q", a)
	}

	// Another device can't name them.
	var r0 refusal
	if _, err := readUploads(mustTree(t, c, w.ID), "dev_other", []string{a}); !errors.As(err, &r0) || r0.code != CodeUploadMissing {
		t.Fatalf("another device's note: %v", err)
	}
	res := startThreadWith(t, c, anyDevice, w, "op_1", "Review the lease", a, b)
	if !res.OK {
		t.Fatalf("startThread: %+v", res)
	}
	if again := startThreadWith(t, c, anyDevice, w, "op_1", "Review the lease", a, b); !again.OK || again.ThreadID != res.ThreadID {
		t.Fatalf("a retry: %+v", again)
	}
	if res := startThreadWith(t, c, anyDevice, w, "op_2", "Again", a); res.Code != CodeUploadMissing {
		t.Fatalf("an upload a note took, named again: %+v", res)
	}

	th := readThread(t, c, w, res.ThreadID)
	note := th.Entries[0]
	dir := th.rootThreadDir() + "01 " + note.At.UTC().Format("2006-01-02") + " You/"
	want := []string{dir + "attachments/lease (2).docx", dir + "attachments/lease.docx"}
	if note.Folder != strings.TrimSuffix(strings.TrimPrefix(dir, th.rootThreadDir()), "/") || !slices.Equal(slices.Sorted(slices.Values(note.Files)), want) {
		t.Fatalf("note folder %q files %v", note.Folder, note.Files)
	}
	if data, _ := c.ReadFile(w.ID, prefixRoot+dir+"attachments/lease (2).docx"); string(data) != "another lease" {
		t.Errorf("second file %q", data)
	}
	if msg, _ := c.ReadFile(w.ID, prefixRoot+dir+"message.md"); !strings.Contains(string(msg), "Review the lease\n\nAttached:\n- `attachments/lease.docx`") {
		t.Errorf("message.md %q", msg)
	}
	v, ok := th.display(0)[0].(noteView)
	if !ok || len(v.Files) != 2 || v.Files[0].Path != prefixRoot+note.Files[0] {
		t.Errorf("the note shows %+v", th.display(0)[0])
	}

	eventually(t, "the runner starts", func() bool { return r.started() == 1 })
	if p := r.prompt(0); !strings.HasPrefix(p, "Review the lease\n\nAttached to this note, in `"+dir+"`:\n- `attachments/lease.docx`") {
		t.Errorf("prompt %q", p)
	}
	r.mu.Lock()
	seen := r.threads[0]
	r.mu.Unlock()
	for _, f := range append(want, dir+"message.md", th.rootThreadDir()+"thread.md") {
		if !slices.Contains(seen, f) {
			t.Errorf("the job didn't get %s: %v", f, seen)
		}
	}
	listing := string(threadListings(mustTree(t, c, w.ID), res.ThreadID)[th.rootThreadDir()+"thread.md"])
	if !strings.Contains(listing, "a note from you in Fount") || !strings.Contains(listing, ", 2 attachments") {
		t.Errorf("thread.md %q", listing)
	}
	r.release <- struct{}{}
	waitThread(t, c, w, res.ThreadID, "the job ends", func(th *threadRecord) bool { return th.Status == StatusIdle })

	// Its edit is an output, an edited copy of the attachment, which stays
	// as it came; its script isn't.
	th = readThread(t, c, w, th.ID)
	var turn threadEntry
	for _, e := range th.Entries {
		if e.Kind == entryTurn {
			turn = e
		}
	}
	out := jobOutbox(turn.JobID)
	if !slices.Equal(slices.Sorted(slices.Values(turn.Outputs)), []string{out + "lease.docx", out + "out.md", out + "report.md"}) {
		t.Fatalf("the turn's outputs %v", turn.Outputs)
	}
	if data, _ := c.ReadFile(w.ID, out+"lease.docx"); string(data) != "the lease, edited" {
		t.Errorf("the output %q", data)
	}
	if data, _ := c.ReadFile(w.ID, prefixRoot+dir+"attachments/lease.docx"); string(data) != "the lease" {
		t.Errorf("the attachment changed: %q", data)
	}
	if has, err := th.hasOutputs(mustTree(t, c, w.ID)); !has || err != nil {
		t.Errorf("the thread has no files to review: %v", err)
	}

	// A note on the thread takes the next folder.
	n := upload(t, c, anyDevice, w, "notes.md", "more")
	if res := threadOp(t, c, w, th.ID, "op_3", 0, "sendNote", noteArgs{Text: "And these", Files: []string{n}}); !res.OK {
		t.Fatalf("sendNote: %+v", res)
	}
	th = readThread(t, c, w, th.ID)
	var last threadEntry
	for _, e := range th.Entries {
		if e.Kind == entryNote {
			last = e
		}
	}
	if last.Text != "And these" || !strings.HasPrefix(last.Folder, "02 ") || len(last.Files) != 1 {
		t.Errorf("the second note %+v", last)
	}
	eventually(t, "the second job starts", func() bool { return r.started() == 2 })
	r.release <- struct{}{}
}

func TestNoteFilesAreUploadPaths(t *testing.T) {
	for _, p := range []string{"files/a.md", "uploads/up_1/a/b.md", "uploads/x/a.md", "uploads/up_1/..", "uploads/up_1"} {
		if (noteArgs{Text: "x", Files: []string{p}}).check() == nil {
			t.Errorf("%q passed", p)
		}
	}
	if err := (noteArgs{Text: "x", Files: []string{"uploads/up_ab_1/a b.md"}}).check(); err != nil {
		t.Error(err)
	}
}

func TestStaleUploadsAreDropped(t *testing.T) {
	c, _, w := newThreadCoordinator(t, `{"model":"m"}`)
	old := uploadDir(anyDevice) + "up_aa_" + "1000" + "/old.md"
	err := c.change(w.ID, anyDevice, func(tr *Tree) error { return tr.Write(old, []byte("x")) })
	if err != nil {
		t.Fatal(err)
	}
	fresh := upload(t, c, anyDevice, w, "fresh.md", "y")
	tr := mustTree(t, c, w.ID)
	dropStaleUploads(tr, anyDevice, time.Now())
	if tr.Has(old) || !tr.Has(uploadDir(anyDevice)+strings.TrimPrefix(fresh, prefixUploads)) {
		t.Errorf("left %v", tr.List(prefixUploads))
	}
}
