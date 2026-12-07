package coordinator

import (
	"fmt"
	"maps"
	"strings"
	"time"
)

// The send codes, and the worker's reply settings: setReplyMode, an
// admin's worker operation (members.go). Every reply is the agent's
// (email-only-agents.md C3), so a person drafts, approves or sends none.
//
//	setReplyMode  {mode, signOff, owner?, firm?, baseRevision, acceptDisclosure?}   mode, signOff, owner and acceptDisclosure are ignored

const (
	CodeMaybeSent           OpCode = "MAYBE_SENT"
	CodeSendFailed          OpCode = "SEND_FAILED"
	CodeSendLimit           OpCode = "SEND_LIMIT"
	CodeInviteLimit         OpCode = "INVITE_LIMIT"
	CodeBadMessage          OpCode = "BAD_MESSAGE"
	CodeMailLapsed          OpCode = "MAIL_LAPSED"
	CodeSendingOff          OpCode = "SENDING_OFF"
	CodeWorkerPaused        OpCode = "WORKER_PAUSED"
	CodeAttachmentsTooLarge OpCode = "ATTACHMENTS_TOO_LARGE"
	CodeAttachmentMissing   OpCode = "ATTACHMENT_MISSING"
)

func init() {
	maps.Copy(opMessages, map[OpCode]string{
		CodeMaybeSent:           "Fount lost Fount Mail's answer, so this may have been sent. Check with the recipients before sending again.",
		CodeSendFailed:          "Fount Mail didn't send this email.",
		CodeSendLimit:           "This email agent has reached its sending limit for today. It can send again tomorrow.",
		CodeInviteLimit:         "This email agent has sent its most invites for today. Copy the invite link and send it yourself, or email it again tomorrow.",
		CodeBadMessage:          "Fount couldn't build this email. Nothing was sent.",
		CodeMailLapsed:          "This email agent's Fount Mail has lapsed. Renew it, then send again.",
		CodeSendingOff:          "Fount Mail isn't sending email yet. Nothing was sent.",
		CodeWorkerPaused:        "This email agent is paused. Resume it first.",
		CodeAttachmentsTooLarge: "The attached files are too large for one email. Untick some and send again.",
		CodeAttachmentMissing:   "An attached file is gone from the workspace. Untick it and send again.",
	})
}

// The worker's reply settings: setReplyMode.

type replyModeArgs struct {
	Mode             string `json:"mode"`
	SignOff          bool   `json:"signOff"`
	Owner            string `json:"owner,omitempty"`
	Firm             string `json:"firm,omitempty"`
	BaseRevision     uint64 `json:"baseRevision"`
	AcceptDisclosure bool   `json:"acceptDisclosure,omitempty"`
}

const maxFirmChars = 120

// applyReplyMode is setReplyMode: the firm the footer names. Mode, signOff,
// owner and acceptDisclosure are taken from old Desktops and ignored:
// replies always go by email to the owners who asked (owners.go).
func (c *Coordinator) applyReplyMode(device, workerID string, env workerOpEnvelope) (OpResult, error) {
	if err := checkID("op", env.OpID); err != nil {
		return OpResult{}, err
	}
	var a replyModeArgs
	if err := decodeArgs(env.Args, &a); err != nil {
		return OpResult{}, err
	}
	if !validReplyMode(a.Mode) {
		return OpResult{}, fmt.Errorf("%w: mode is notify or full", ErrInvalid)
	}
	a.Firm = strings.Join(strings.Fields(a.Firm), " ")
	if len([]rune(a.Firm)) > maxFirmChars {
		return OpResult{}, fmt.Errorf("%w: firm is at most %d characters", ErrInvalid, maxFirmChars)
	}
	hash := argsHash("", env.Kind, a)
	var result OpResult
	err := c.change(workerID, device, func(t *Tree) error {
		ops, err := loadOpLog(t, workerOps)
		if err != nil {
			return err
		}
		if r, ok := retried(ops, env.OpID, hash, 0); ok {
			result = r
			return nil
		}
		rs, err := loadReplySettings(t)
		if err != nil {
			return err
		}
		if err := stale(a.BaseRevision, rs.Revision); err != nil {
			result = refused(rs.Revision, CodeWorkerChanged)
			result.Detail = err.(refusal).detail
			return nil
		}
		// Owner is from before owners were worked out (owners.go), and
		// ignored: only the firm name is kept.
		rs.Revision++
		rs.Owner, rs.Firm = "", a.Firm
		result = OpResult{OK: true, Revision: rs.Revision}
		ops[env.OpID] = loggedOp{ArgsHash: hash, Revision: rs.Revision, Result: result, At: time.Now().UTC()}
		if err := writeJSON(t, replySettingsPath, rs); err != nil {
			return err
		}
		return saveOpLog(t, workerOps, ops)
	})
	return result, err
}
