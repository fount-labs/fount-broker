package coordinator

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
)

// Files with a note (new-tab-agent-threads.md N4). The app uploads each file
// first:
//
//	PUT /v1/workers/{id}/uploads/{name}
//	body: the file's bytes
//
// which answers {"path": "uploads/<upload id>/<name>"}. A startThread or
// sendNote names those paths in its files. Applying it moves each into the
// note's own message folder in the thread, threads/<thread>/<nn date You>/,
// as attachments/<name> beside a message.md with the note's text, where a job
// reads them as it reads an email's attachments. They go in the thread, never
// the worker's Files, so anyone who can write to the agent can send them.
//
// An upload is its device's alone: it's kept under a key of the device, so
// another device's note can't name it. One no note took is dropped a day
// after it came, when that device next sends files.

const (
	prefixUploads = "uploads/"
	uploadTTL     = 24 * time.Hour
	noteWho       = "You"

	CodeUploadMissing OpCode = "UPLOAD_MISSING"
)

func init() {
	maps.Copy(opMessages, map[OpCode]string{
		CodeUploadMissing: "An attached file didn't reach Fount Cloud, or was sent already. Attach it again.",
	})
}

// uploadDir is where device's uploads are kept in the worker's tree.
func uploadDir(device string) string {
	return prefixUploads + sha256Hex([]byte(device))[:16] + "/"
}

// uploadID is a new upload's id: when it came, and random.
func uploadID(now time.Time) (string, error) {
	id, err := newID("up")
	if err != nil {
		return "", err
	}
	return id + "_" + strconv.FormatInt(now.Unix(), 10), nil
}

// uploadAge is how old an upload id says it is, and whether it says.
func uploadAge(id string, now time.Time) (time.Duration, bool) {
	i := strings.LastIndexByte(id, '_')
	sec, err := strconv.ParseInt(id[i+1:], 10, 64)
	if i < 0 || err != nil {
		return 0, false
	}
	return now.Sub(time.Unix(sec, 0)), true
}

// checkUploadName checks a file's name for an upload: one path part.
func checkUploadName(name string) error {
	if strings.Contains(name, "/") {
		return fmt.Errorf("%w: a file's name has no '/'", ErrInvalid)
	}
	return checkPath(name)
}

// checkUploadPath checks a path a note names: uploads/<upload id>/<name>.
func checkUploadPath(p string) error {
	parts := strings.Split(p, "/")
	if len(parts) != 3 || parts[0]+"/" != prefixUploads || !strings.HasPrefix(parts[1], "up_") {
		return fmt.Errorf("%w: a note's file %q isn't an upload's path", ErrInvalid, p)
	}
	if err := checkUploadName(parts[1]); err != nil {
		return err
	}
	return checkUploadName(parts[2])
}

// Upload keeps a file device sent for a note, and answers the path a note
// names it by.
func (c *Coordinator) Upload(device, workerID, name string, data []byte) (string, error) {
	if err := checkUploadName(name); err != nil {
		return "", err
	}
	id, err := uploadID(time.Now())
	if err != nil {
		return "", err
	}
	rel := prefixUploads + id + "/" + name
	err = c.change(workerID, device, func(t *Tree) error {
		return t.Write(uploadDir(device)+id+"/"+name, data)
	})
	return rel, err
}

// noteFile is an upload a note takes: its name, and its bytes.
type noteFile struct {
	from string
	name string
	data []byte
}

// readUploads reads the uploads a note names, as device. One that isn't there
// is UPLOAD_MISSING. It writes nothing, so a refusal after it leaves no trace.
func readUploads(t *Tree, device string, files []string) ([]noteFile, error) {
	out := make([]noteFile, 0, len(files))
	for _, f := range files {
		from := uploadDir(device) + strings.TrimPrefix(f, prefixUploads)
		data, err := t.Read(from)
		if errors.Is(err, ErrNotFound) {
			return nil, refusal{code: CodeUploadMissing, detail: map[string]string{"path": f}}
		}
		if err != nil {
			return nil, err
		}
		out = append(out, noteFile{from: from, name: path.Base(f), data: data})
	}
	return out, nil
}

// placeNoteFiles makes a note with files its message folder in th: message.md
// with the note's text, and the files under attachments/, numbered when two
// share a name. It takes the uploads, drops device's stale ones, and answers
// the folder and the files' worker-root paths.
func placeNoteFiles(t *Tree, th *threadRecord, device, text string, files []noteFile, now time.Time) (string, []string, error) {
	if len(files) == 0 {
		return "", nil, nil
	}
	folder := th.takeMessageFolder(now, noteWho, "")
	dir := th.rootThreadDir() + folder + "/"
	taken := map[string]bool{}
	var paths []string
	for _, f := range files {
		p := dir + "attachments/" + uniqueName(f.name, taken)
		if err := t.Write(prefixRoot+p, f.data); err != nil {
			return "", nil, err
		}
		t.Remove(f.from)
		paths = append(paths, p)
	}
	var b strings.Builder
	b.WriteString("```text\nFrom: You, in Fount\nDate: " + now.UTC().Format(time.RFC1123Z) + "\n```\n\n")
	b.WriteString(text + "\n\nAttached:\n")
	for _, p := range paths {
		b.WriteString("- " + codeSpan("attachments/"+path.Base(p)) + "\n")
	}
	if err := t.Write(prefixRoot+dir+"message.md", []byte(b.String())); err != nil {
		return "", nil, err
	}
	dropStaleUploads(t, device, now)
	return folder, paths, nil
}

func dropStaleUploads(t *Tree, device string, now time.Time) {
	dir := uploadDir(device)
	for _, p := range t.List(dir) {
		id, _, _ := strings.Cut(strings.TrimPrefix(p, dir), "/")
		if age, ok := uploadAge(id, now); !ok || age > uploadTTL {
			t.Remove(p)
		}
	}
}

// withFiles is a note's instruction with the files that came with it named.
func withFiles(text string, paths []string) string {
	if len(paths) == 0 {
		return text
	}
	var b strings.Builder
	b.WriteString(text + "\n\nAttached to this note, in " + codeSpan(path.Dir(path.Dir(paths[0]))+"/") + ":\n")
	for _, p := range paths {
		b.WriteString("- " + codeSpan("attachments/"+path.Base(p)) + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// upload is the route: PUT …/workers/{id}/uploads/{name}.
func (a *api) upload(rw http.ResponseWriter, r *http.Request) {
	if _, err := a.worker(r); err != nil {
		fail(rw, statusOf(err), err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxFileBody+1))
	if err != nil {
		fail(rw, http.StatusBadRequest, err)
		return
	}
	if len(data) > maxFileBody {
		fail(rw, http.StatusRequestEntityTooLarge, fmt.Errorf("files are at most %d bytes here", maxFileBody))
		return
	}
	p, err := a.c.Upload(a.device(), r.PathValue("id"), r.PathValue("name"), data)
	if err != nil {
		fail(rw, statusOf(err), err)
		return
	}
	reply(rw, http.StatusOK, map[string]string{"path": p})
}
