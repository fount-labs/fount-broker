package coordinator

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// A worker's tree has five parts. Only "root/" is the worker root the agent sees
// (m4-cloud-runners.md §5.5); the rest are kept for the runner or the app, and
// "record/" (thread.go) only for the app: no job is given it.
const (
	prefixRoot  = "root/"
	prefixFount = "fount/" // the workspace's .fount folder: sessions and transcripts
	prefixIndex = "index/" // the kept index (§5.5), opaque
	prefixJobs  = "jobs/"  // per job: the runner's events and stderr, and its outbox
	// pathIndexed is rootDigest of the files the kept index was built from.
	pathIndexed = "indexed"
)

const fountDir = ".fount"

// Folders are open to all because the runner image runs as its own user; the
// job's parent folder is private to the coordinator.
const (
	dirMode  = 0o777
	fileMode = 0o666
)

// The worker root's folders (§5.5): the worker's Files, its threads, the
// reply's files, and a job's scratch space. outbox/ and scratch/ are never
// kept in the tree, so every job starts with them empty.
const (
	dirFiles   = "files/"
	dirThreads = "threads/"
	dirOutbox  = "outbox/"
	dirScratch = "scratch/"
)

// A scope is the part of a worker's tree one job is given (docs/plans/
// one-reply-mode.md phase 3 in the Fount repo): a mail job reads only its own thread, the worker's Files,
// instructions and memory, and its own session. The job has no route back
// for files, and its scripts can read all of the workspace and the index, so
// what materialize packs is everything it can read. Nil is the whole tree.
type jobScope struct {
	// threadID is the job's thread; thread its folder in the worker root,
	// threads/<folder>/, and session its session id.
	threadID string
	thread   string
	session  string
}

// The root files every job reads: the worker's purpose and memory, which
// people wrote, and the Files a person added or accepted for every job.
var scopedRoot = []string{prefixRoot + "instructions.md", prefixRoot + "memory.md"}

func (sc *jobScope) root(p string) bool {
	return slices.Contains(scopedRoot, p) || strings.HasPrefix(p, prefixRoot+dirFiles) ||
		(sc.thread != "" && strings.HasPrefix(p, prefixRoot+sc.thread))
}

// fount is the session's own files under .fount/conversations/: its
// transcript, its saved waits (runtime/) and its grants (grants/). Subagent
// sessions aren't named by their parent, so a scoped job is given none.
func (sc *jobScope) fount(p string) bool {
	rel, ok := strings.CutPrefix(p, prefixFount+"conversations/")
	if !ok || sc.session == "" {
		return false
	}
	dir, file := path.Split(rel)
	return file == sc.session+".json" && (dir == "" || dir == "runtime/" || dir == "grants/")
}

// keepOwn drops what a scoped job wrote under .fount/ outside its own
// session: another thread's transcript, which that thread's next job reads,
// would carry this thread's mail to that thread's requesters.
func (sc *jobScope) keepOwn(r *Results) {
	for p := range r.Writes {
		if strings.HasPrefix(p, prefixFount) && !sc.fount(p) {
			delete(r.Writes, p)
			r.Dropped = append(r.Dropped, fountDir+"/"+strings.TrimPrefix(p, prefixFount))
		}
	}
}

// index is a page-cache entry of a file the job is given: the cache is keyed
// by the file's SHA-256, as the tree's hashes are. The kept full index isn't
// given, so the runner, finding no manifest, builds one over what it has.
func (sc *jobScope) index(p string, hashes map[string]bool) bool {
	name, ok := strings.CutPrefix(p, prefixIndex+"pages/")
	key, _, _ := strings.Cut(name, ".")
	return ok && !strings.Contains(name, "/") && hashes[key]
}

// materialize writes a worker's tree into a job's folders and returns the hash of
// each root file it wrote, so collect can tell what the job changed.
func materialize(t *Tree, dirs JobDirs) (map[string]string, error) {
	return materializeScoped(t, dirs, nil)
}

// materializeScoped is materialize of what scope gives, or of the whole tree
// when scope is nil.
func materializeScoped(t *Tree, dirs JobDirs, scope *jobScope) (map[string]string, error) {
	given := map[string]string{}
	for _, d := range []string{dirs.Workspace, dirs.Index, dirs.Data} {
		if err := os.MkdirAll(d, dirMode); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, dirMode); err != nil {
			return nil, err
		}
	}
	place := func(path, dir, rel string) error {
		data, err := t.Read(path)
		if err != nil {
			return err
		}
		return writeInto(dir, rel, data)
	}
	hashes := map[string]bool{}
	for _, p := range t.List(prefixRoot) {
		if scope != nil && !scope.root(p) {
			continue
		}
		rel := strings.TrimPrefix(p, prefixRoot)
		if err := place(p, dirs.Workspace, rel); err != nil {
			return nil, err
		}
		given[rel], _ = t.Hash(p)
		hashes[given[rel]] = true
	}
	for _, p := range t.List(prefixFount) {
		if scope != nil && !scope.fount(p) {
			continue
		}
		if err := place(p, filepath.Join(dirs.Workspace, fountDir), strings.TrimPrefix(p, prefixFount)); err != nil {
			return nil, err
		}
	}
	for _, p := range t.List(prefixIndex) {
		if scope != nil && !scope.index(p, hashes) {
			continue
		}
		if err := place(p, dirs.Index, strings.TrimPrefix(p, prefixIndex)); err != nil {
			return nil, err
		}
	}
	for _, d := range []string{dirFiles, dirOutbox, dirScratch} {
		if err := os.MkdirAll(filepath.Join(dirs.Workspace, d), dirMode); err != nil {
			return nil, err
		}
	}
	return given, nil
}

// writeListings writes threads/index.md and each thread's thread.md into an
// agent job's workspace, from the thread records, and adds them to given.
// They are never kept, so they can't go stale; a change a job makes to them
// is dropped as any input's is. A scoped job's list only its own thread.
func writeListings(t *Tree, workspace string, given map[string]string, scope *jobScope) error {
	only := ""
	if scope != nil {
		only = cmp.Or(scope.threadID, "-")
	}
	for rel, data := range threadListings(t, only) {
		if err := writeInto(workspace, rel, data); err != nil {
			return err
		}
		given[rel] = hashOf(data)
	}
	return nil
}

func writeInto(dir, rel string, data []byte) error {
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), dirMode); err != nil {
		return err
	}
	return os.WriteFile(full, data, fileMode)
}

// Results is what a finished job adds to its worker's tree.
type Results struct {
	// Writes maps tree paths to their new contents.
	Writes map[string][]byte
	// Index, from the index step only, replaces the kept index whole. Nil
	// keeps it.
	Index map[string][]byte
	// Dropped lists files the runner wrote where a job may not.
	Dropped []string
}

// Limits on what one job can hand back, so a runner can't fill the coordinator's
// memory or the worker's storage.
const (
	maxResultFiles = 20000
	maxResultBytes = 2 << 30
	maxFileBytes   = 512 << 20
)

// collect reads back what a job left (§5.5): the workspace's .fount folder,
// and the job's outputs, at jobs/<job id>/outbox/. Every file the job made or
// changed is an output, wherever it wrote it, so the agent needn't know where
// files go: what it put in outbox/ by its path there, one under files/ by its
// path under files/, one in threads/ by its name, and any other by its path.
// A name that's taken is numbered. What the job was given stays as it was, so
// an edit of one is an edited copy. Never kept: scratch/, the index, which
// only the index step writes, scripts and system clutter (notOutput), and the
// inputs a job reads but can't change, which are dropped and counted:
// instructions.md, memory.md, and the emails and listings in threads/.
// What the job said changed in each output (outputsFile) is kept beside them.
// thread is the job's own thread folder (threads/<folder>/), or "".
func collect(dirs JobDirs, given map[string]string, jobID, thread string) (*Results, error) {
	r := &Results{Writes: map[string][]byte{}}
	made := map[string][]byte{}
	wrote := map[string]string{}
	var said []byte
	budget := &budget{}
	err := walkFiles(dirs.Workspace, budget, func(rel string, data []byte) {
		switch {
		case strings.HasPrefix(rel, fountDir+"/"):
			r.Writes[prefixFount+strings.TrimPrefix(rel, fountDir+"/")] = data
		case rel == outputsFile:
			said = data
		case strings.HasPrefix(rel, dirScratch):
		case given[rel] == hashOf(data):
		case notOutput(rel):
		case isInput(rel):
			r.Dropped = append(r.Dropped, rel)
		case strings.HasPrefix(rel, dirOutbox):
			wrote[rel] = jobOutbox(jobID) + strings.TrimPrefix(rel, dirOutbox)
			r.Writes[wrote[rel]] = data
		default:
			made[rel] = data
		}
	}, &r.Dropped)
	if err != nil {
		return nil, err
	}
	taken := map[string]bool{}
	for p := range r.Writes {
		if out, ok := strings.CutPrefix(p, jobOutbox(jobID)); ok {
			taken[strings.ToLower(out)] = true
		}
	}
	edited := map[string]string{}
	for _, rel := range slices.Sorted(maps.Keys(made)) {
		out := jobOutbox(jobID) + uniqueName(outputName(rel), taken)
		r.Writes[out] = made[rel]
		wrote[rel] = out
		if _, ok := given[rel]; ok {
			edited[out] = rel
		}
	}
	if err := keepOutboxSources(r, given, edited, jobID, thread); err != nil {
		return nil, err
	}
	if err := keepOutputSummaries(r, said, wrote, given, jobID); err != nil {
		return nil, err
	}
	return r, nil
}

// outputsFile is where a job says what changed in each file it made or
// edited (new-tab-agent-threads.md R2): {path: summary}, by the path it
// wrote the file at. It is under scratch/, so it is never an output itself,
// and the agent's file tools can write it, which they refuse under .fount/.
const outputsFile = dirScratch + "outputs.json"

// maxSummaryRunes bounds an output's summary: one line in the reply's list.
const maxSummaryRunes = 200

// outputSummariesPath holds what the job said changed in each outbox file,
// by its tree path (jobs/<job id>/outbox/…).
func outputSummariesPath(jobID string) string { return prefixJobs + jobID + "/summaries.json" }

// keepOutputSummaries keeps the summaries a job wrote to outputsFile (said)
// for its outputs: wrote is each output's path in the workspace and its
// tree path. A key names an output by the path the job wrote it at, by its
// outbox path, or by a file name only one output has. A summary is its
// first line. An unchanged copy of a given file has none: nothing changed
// in it. What doesn't parse or name an output is left out: the reply still
// says whether each file is new or changed.
func keepOutputSummaries(r *Results, said []byte, wrote, given map[string]string, jobID string) error {
	var raw map[string]any
	if len(said) == 0 || json.Unmarshal(said, &raw) != nil {
		return nil
	}
	same := map[string]bool{}
	for _, hash := range given {
		same[hash] = true
	}
	byName := map[string][]string{}
	for rel, out := range wrote {
		for _, name := range []string{path.Base(rel), path.Base(out)} {
			name = strings.ToLower(name)
			if !slices.Contains(byName[name], out) {
				byName[name] = append(byName[name], out)
			}
		}
	}
	summaries := map[string]string{}
	for key, v := range raw {
		text, _ := v.(string)
		text = cut(firstLine(text), maxSummaryRunes)
		key = strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(strings.TrimSpace(key), `\`, "/")), "/")
		out, ok := wrote[key]
		if !ok {
			if rest, inOutbox := strings.CutPrefix(key, dirOutbox); inOutbox {
				out = jobOutbox(jobID) + rest
				_, ok = r.Writes[out]
			}
		}
		if outs := byName[strings.ToLower(path.Base(key))]; !ok && len(outs) == 1 {
			out, ok = outs[0], true
		}
		if ok && text != "" && !same[hashOf(r.Writes[out])] {
			summaries[out] = text
		}
	}
	if len(summaries) == 0 {
		return nil
	}
	data, err := json.Marshal(summaries)
	if err != nil {
		return err
	}
	r.Writes[outputSummariesPath(jobID)] = data
	return nil
}

// outputName is the path under the outbox of a file a job made or changed
// outside outbox/.
func outputName(rel string) string {
	if rest, ok := strings.CutPrefix(rel, dirFiles); ok {
		return rest
	}
	if strings.HasPrefix(rel, dirThreads) {
		return path.Base(rel)
	}
	return rel
}

// isInput says rel is a file a job reads but can't change: the worker's
// purpose and memory, which people write, and in threads/ the emails and the
// listings, which the coordinator writes.
func isInput(rel string) bool {
	if rel == "instructions.md" || rel == "memory.md" {
		return true
	}
	name := path.Base(rel)
	return strings.HasPrefix(rel, dirThreads) && (name == "message.md" || name == "thread.md" || rel == dirThreads+"index.md")
}

// scriptExts are the kinds of file a script is. A job's scripts are how it
// did the work, not what it hands back, so they're never an output.
var scriptExts = []string{
	".py", ".pyc", ".ipynb", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts",
	".rb", ".pl", ".php", ".ps1", ".bat", ".cmd", ".r", ".lua",
}

// notOutput says rel is never an output, and not worth counting as dropped:
// a script, or what tools leave behind (hidden files and folders, caches,
// editors' lock and backup files).
func notOutput(rel string) bool {
	for _, part := range strings.Split(rel, "/") {
		if strings.HasPrefix(part, ".") || part == "__pycache__" || part == "node_modules" {
			return true
		}
	}
	name := path.Base(rel)
	lower := strings.ToLower(name)
	return slices.Contains(scriptExts, path.Ext(lower)) || strings.HasPrefix(name, "~$") ||
		strings.HasSuffix(name, "~") || lower == "thumbs.db" || lower == "desktop.ini"
}

// jobOutbox is where a job's outbox is kept in the tree, ending in "/": the
// files its draft carries until it's sent or discarded.
func jobOutbox(jobID string) string { return prefixJobs + jobID + "/outbox/" }

// outboxSourcesPath holds, for each outbox file that is a file the job was
// given, that file: a copy, edited or not (§5.5, "A move never deletes in
// Cloud").
func outboxSourcesPath(jobID string) string { return prefixJobs + jobID + "/outbox.json" }

// outboxSource is the given file an outbox file is: its path in the worker
// root and the version's hash. Same says the outbox file's bytes are that
// version's; otherwise it is an edited copy, by its name.
type outboxSource struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Same   bool   `json:"same,omitempty"`
}

// keepOutboxSources records which given file each outbox file is, if any:
// the one with the same bytes, or else the one it's an edit of (edited), or
// else the one with the same name, a version's " v<n>" aside (sourceName).
// Bytes and names prefer the job's own thread, then the worker's Files, then
// the first path.
func keepOutboxSources(r *Results, given, edited map[string]string, jobID, thread string) error {
	rank := func(rel string) int {
		switch {
		case thread != "" && strings.HasPrefix(rel, thread):
			return 0
		case strings.HasPrefix(rel, dirFiles):
			return 1
		}
		return 2
	}
	better := func(rel, cur string) bool {
		return cmp.Or(cmp.Compare(rank(rel), rank(cur)), strings.Compare(rel, cur)) < 0
	}
	byHash, byName := map[string]string{}, map[string]string{}
	for rel, hash := range given {
		if cur, ok := byHash[hash]; !ok || better(rel, cur) {
			byHash[hash] = rel
		}
		name := sourceName(path.Base(rel))
		if cur, ok := byName[name]; !ok || better(rel, cur) {
			byName[name] = rel
		}
	}
	sources := map[string]outboxSource{}
	for p, data := range r.Writes {
		if !strings.HasPrefix(p, jobOutbox(jobID)) {
			continue
		}
		if from, ok := byHash[hashOf(data)]; ok {
			sources[p] = outboxSource{Path: from, SHA256: given[from], Same: true}
		} else if from, ok := edited[p]; ok {
			sources[p] = outboxSource{Path: from, SHA256: given[from]}
		} else if from, ok := byName[sourceName(path.Base(p))]; ok {
			sources[p] = outboxSource{Path: from, SHA256: given[from]}
		}
	}
	if len(sources) == 0 {
		return nil
	}
	data, err := json.Marshal(sources)
	if err != nil {
		return err
	}
	r.Writes[outboxSourcesPath(jobID)] = data
	return nil
}

// sourceName is name as an edited copy is matched to its source: lower case,
// without a trailing " v<n>" on its stem, as versionName adds.
func sourceName(name string) string {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" {
		stem, ext = name, ""
	}
	if i := strings.LastIndex(stem, " v"); i > 0 && isDigits(stem[i+2:]) {
		stem = stem[:i]
	}
	return strings.ToLower(stem + ext)
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// collectIndex reads back the index the index step built.
func collectIndex(dirs JobDirs) (*Results, error) {
	r := &Results{Writes: map[string][]byte{}, Index: map[string][]byte{}}
	err := walkFiles(dirs.Index, &budget{}, func(rel string, data []byte) { r.Index[rel] = data }, &r.Dropped)
	return r, err
}

// rootDigest names the worker's files as they are: their paths and contents.
func rootDigest(t *Tree) string {
	h := sha256.New()
	for _, p := range t.List(prefixRoot) {
		hash, _ := t.Hash(p)
		fmt.Fprintf(h, "%q %s\n", p, hash)
	}
	return hex.EncodeToString(h.Sum(nil))
}

type budget struct{ files, bytes int64 }

// walkFiles calls keep for each regular file under dir, by its slash path.
// Links, devices and anything else that isn't a plain file are never followed
// or read: a runner could point one at the coordinator's own files.
func walkFiles(dir string, b *budget, keep func(rel string, data []byte), dropped *[]string) error {
	return filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, full)
		if err != nil || rel == "." {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || checkPath(rel) != nil {
			*dropped = append(*dropped, rel)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b.files++
		b.bytes += info.Size()
		if b.files > maxResultFiles || b.bytes > maxResultBytes || info.Size() > maxFileBytes {
			return fmt.Errorf("the job left more than its limits allow (%d files, %d bytes, or a file over %d bytes)", maxResultFiles, maxResultBytes, maxFileBytes)
		}
		data, err := readRegular(full)
		if err != nil {
			return err
		}
		keep(rel, data)
		return nil
	})
}

// readRegular opens without following a final link, in case the file was
// swapped for one after the walk saw it. A runner that is still running could
// do that; the coordinator collects only after it exits.
func readRegular(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", path)
	}
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, err
	}
	return data, nil
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// givenRecord is jobs/<id>/given.json: whether the job was scoped and each
// worker-root file it was given, by path, with its hash.
type givenRecord struct {
	Scoped bool              `json:"scoped"`
	Given  map[string]string `json:"given"`
}

func givenPath(jobID string) string { return prefixJobs + jobID + "/given.json" }

// jobScopeOf is the scope of a job on threadID: the thread's, since every
// worker replies by email without sign-off (docs/plans/one-reply-mode.md
// phase 3, permissions.md decision 12). A job a device queued on a thread
// the coordinator doesn't keep (POST /jobs) is a person's in the app, and
// nothing it writes is emailed by itself, so it gets the whole worker (nil),
// as it did before every worker was scoped.
func jobScopeOf(t *Tree, threadID string) (*jobScope, error) {
	sc := &jobScope{threadID: threadID}
	if threadID == "" {
		return sc, nil
	}
	th, err := loadThread(t, threadID)
	if errors.Is(err, ErrNoThread) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if th.Folder != "" {
		sc.thread = th.rootThreadDir()
	}
	sc.session = th.SessionID
	return sc, nil
}

// ranScoped says jobID's job was given only its scope.
func ranScoped(t *Tree, jobID string) bool {
	var g givenRecord
	ok, err := readJSON(t, givenPath(jobID), &g)
	return ok && err == nil && g.Scoped
}
