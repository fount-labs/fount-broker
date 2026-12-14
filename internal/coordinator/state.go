package coordinator

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// State is what the coordinator keeps on its encrypted volume: which workers it
// holds, their wrapped DEKs, the last manifest version committed for each, and
// the job queue (fount-cloud-agents.md §4.2). It holds no user content: job
// specs are kept only until the job starts.
//
// One JSON file, rewritten whole on each change, is enough for a skeleton. It
// moves to SQLite on the volume when the queue grows.
type State struct {
	Workers map[string]*Worker `json:"workers"`
	Jobs    map[string]*Job    `json:"jobs"`
	// Seq orders jobs, so the queue is first in, first out.
	Seq uint64 `json:"seq"`
	// Teams are the teams' membership logs (teamlog.go), and SecuritySeq
	// counts the changes to them (commitSecurity).
	Teams       map[string]*Team `json:"teams,omitempty"`
	SecuritySeq uint64           `json:"securitySeq,omitempty"`
	// SecurityGen is the coordinator generation that made change
	// SecuritySeq, which securityDigest covers.
	SecurityGen uint64 `json:"securityGen,omitempty"`
	// TeamMints are firm teams' ids the coordinator made (MintTeam) whose
	// first list hasn't been appended yet, each with the account it was made
	// for: one at a time per account.
	TeamMints map[string]string `json:"teamMints,omitempty"`
	// Releases are deleted workers' edge mailboxes (hex) still to remove
	// at the edge (release.go).
	Releases []string `json:"releases,omitempty"`
	// Removed are the workers the coordinator removed with no entry in
	// their team's log, by worker id, each with its cause
	// (accountdeleted.go): kept, and covered by securityDigest, so an
	// auditor tells them from an owner's removal, and a log that still
	// names one isn't taken for a damaged volume.
	Removed map[string]Removal `json:"removed,omitempty"`
	// Restored is set on a volume a backup was restored onto (restore.go),
	// or found behind the newest backup at boot (countedtree.go).
	Restored *RestoreMark `json:"restored,omitempty"`
	// Counted is each worker's tree version at its last counted change
	// (countedtree.go), which securityDigest covers: written only by
	// commitSecurity.
	Counted map[string]uint64 `json:"counted,omitempty"`
	// Credits are the accounts whose jobs wait for credits (credits.go), by
	// account.
	Credits map[string]*CreditsWait `json:"credits,omitempty"`
	// AccountEmails are the verified emails accounts' devices last connected
	// with (accountemail.go), by account then device.
	AccountEmails map[string]map[string]AccountEmail `json:"accountDeviceEmails,omitempty"`
	// ProvedOwners are, by license, the owners whose signed mail has passed
	// decide on one of the license's workers, and when first: the edge mails
	// only an owner it has proved, and refuses a whole message with one it
	// hasn't, so the coordinator mails no one else (owners.go).
	ProvedOwners map[string]map[string]time.Time `json:"provedOwners,omitempty"`
	// LicenseSigners are, by license, the DKIM signature hashes its workers'
	// mail carried, and where each first arrived, for two days
	// (licensesigners.go).
	LicenseSigners map[string]map[string]licenseSigner `json:"licenseSigners,omitempty"`
	// Saves counts the saves of this state, so a volume behind the newest
	// backup of it is seen at boot (countedtree.go).
	Saves uint64 `json:"saves,omitempty"`
}

type Worker struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	// WrappedDEK is nil for a worker made over the client channel until its
	// DEK is granted (grant.go).
	WrappedDEK []byte    `json:"wrappedDek"`
	Version    uint64    `json:"version"`
	Created    time.Time `json:"created"`
	// Team is the team whose log decides who may act for the worker, empty
	// until a list adds it; a team worker's Account is its team. Devices may
	// act for it over the client channel, derived from that log (members.go),
	// and DEKCommitment is the one the list signed, which a device opening
	// its wrap checks. A worker the dev API made has none.
	Team          string   `json:"team,omitempty"`
	Devices       []Device `json:"devices,omitempty"`
	DEKCommitment string   `json:"dekCommitment,omitempty"`
	// DEKEpochs are the DEKs it was given after WrappedDEK, one each time a
	// device lost its reach (dekepoch.go), and ManifestEpoch the one its
	// manifest was last recorded under.
	DEKEpochs     []DEKEpoch `json:"dekEpochs,omitempty"`
	ManifestEpoch uint32     `json:"manifestEpoch,omitempty"`
	// Mailbox is the worker's mailbox id at the edge, once it has an
	// address, so the mail loop knows to read it (mailbox.go). Its keys are
	// in the worker's tree.
	Mailbox string `json:"mailbox,omitempty"`
	// License is the account whose license hash the worker's mailbox was
	// made under, which the edge binds every address under its handle to
	// (fount-mail-edge ErrLicenseMismatch): its creator's, kept when a list
	// adds the worker and Account becomes the team, which pays. Empty for a
	// worker no list has added, and for one added before it was kept;
	// Account is both then.
	License string `json:"license,omitempty"`
	// Senders are the addresses an admin added to who may email it, and
	// SendersRevision their list's revision: a copy of its tree's
	// senders.json (senders.go), so owners are worked out from the state.
	Senders         []string `json:"senders,omitempty"`
	SendersRevision uint64   `json:"sendersRevision,omitempty"`
}

type JobState string

const (
	JobQueued  JobState = "queued"
	JobRunning JobState = "running"
	// JobFinished is a runner that exited 0: ready for review or waiting for an
	// answer. Telling those apart means reading the runner's events, which the
	// coordinator keeps but doesn't parse yet.
	JobFinished JobState = "finished"
	JobFailed   JobState = "failed"
	// JobWaitingCredits is a job that waits for the account's credits
	// (credits.go): the runner stopped it, exit 3, as a model call was
	// refused for them, or it was queued while they were out. It holds its
	// spec, as a queued job does, and starts from the start again.
	JobWaitingCredits JobState = "waiting_credits"
	// JobCancelled is a job a thread operation stopped. A running one keeps
	// its worker busy until its runner stops.
	JobCancelled JobState = "cancelled"
)

type Job struct {
	ID       string   `json:"id"`
	WorkerID string   `json:"workerId"`
	Seq      uint64   `json:"seq"`
	State    JobState `json:"state"`
	// Spec is dropped once the job starts; the instruction is user content.
	Spec     *JobSpec  `json:"spec,omitempty"`
	ThreadID string    `json:"threadId"`
	Runner   string    `json:"runner,omitempty"`
	Error    string    `json:"error,omitempty"`
	Queued   time.Time `json:"queued"`
	Started  time.Time `json:"started,omitzero"`
	Ended    time.Time `json:"ended,omitzero"`
	// Waiting is when it began to wait for credits, while it does.
	Waiting time.Time `json:"waiting,omitzero"`
	// Kept counts what the job's results added to the worker's tree, and
	// Dropped what the runner wrote where a job may not.
	Kept    int `json:"kept,omitempty"`
	Dropped int `json:"dropped,omitempty"`
	// Scoped says the job was given only its thread and the worker's Files
	// (jobScopeOf); jobs/<id>/given.json says what it was given.
	Scoped bool `json:"scoped,omitempty"`
	// Steps is what each sandbox the job ran took: the index step, if it ran,
	// then the agent. It sizes the pool (m4-cloud-runners.md §5.2a).
	Steps []StepUsage `json:"steps,omitempty"`
	// Model is the model id the job ran on: its agent's (setModel), or the
	// default's. Empty until it starts, and for a job whose settings name
	// none.
	Model string `json:"model,omitempty"`
}

// unfinished says j may still run: queued, running or waiting for credits.
func (j *Job) unfinished() bool {
	return j.State == JobQueued || j.State == JobRunning || j.State == JobWaitingCredits
}

// StepUsage is one sandbox's run, as its runner reported it.
type StepUsage struct {
	Mode     string  `json:"mode"`
	Exit     int     `json:"exit"`
	Seconds  float64 `json:"seconds"`
	PeakMiB  int64   `json:"peakMiB"`
	OOMKills int64   `json:"oomKills,omitempty"`
}

func statePath(dir string) string { return filepath.Join(dir, "state.json") }

// LoadState reads the volume's state, or starts empty. A job that was running
// when the coordinator stopped is failed, not run again: it may have sent mail.
func LoadState(dir string) (*State, error) {
	s := &State{Workers: map[string]*Worker{}, Jobs: map[string]*Job{}, Teams: map[string]*Team{}, TeamMints: map[string]string{}, Credits: map[string]*CreditsWait{}}
	data, err := os.ReadFile(statePath(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("%s: %w", statePath(dir), err)
	}
	if s.Workers == nil {
		s.Workers = map[string]*Worker{}
	}
	if s.Jobs == nil {
		s.Jobs = map[string]*Job{}
	}
	if s.Teams == nil {
		s.Teams = map[string]*Team{}
	}
	if s.TeamMints == nil {
		s.TeamMints = map[string]string{}
	}
	if s.Credits == nil {
		s.Credits = map[string]*CreditsWait{}
	}
	for _, j := range s.Jobs {
		switch {
		case j.State == JobRunning:
			j.State = JobFailed
			j.Error = "the coordinator restarted while this job ran"
			j.Ended = time.Now().UTC()
		case j.State == JobCancelled && j.Ended.IsZero():
			// Cancelled while it ran, and never seen to stop.
			j.Ended = time.Now().UTC()
		}
	}
	return s, nil
}

func (s *State) Save(dir string) error {
	s.Saves++
	data, err := json.Marshal(s)
	if err == nil {
		err = writeFileAtomic(statePath(dir), data)
	}
	if err != nil {
		s.Saves--
	}
	return err
}
