package runner

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Escalation errors. They are exported so that callers can tell "the model
// asked for something invalid" apart from "the user said no".
var (
	// ErrEscalationNotWider means the target mode is the same as, or narrower
	// than, the current one. Such a request is rejected without asking anyone.
	ErrEscalationNotWider = errors.New("escalation target must be strictly wider than the current mode")
	// ErrEscalationJustification means the request carried no usable reason.
	ErrEscalationJustification = errors.New("escalation needs a non-empty justification")
	// ErrNoApprover means no approval service is configured.
	ErrNoApprover = errors.New("no approver is configured")
	// ErrEscalationRejected means the user refused. The command stays denied.
	ErrEscalationRejected = errors.New("escalation rejected: the command stays denied, so stop and explain instead of working around it")
	// ErrCommandDenied means the command was denied earlier and no grant was
	// supplied for it.
	ErrCommandDenied = errors.New("command stays denied after a rejected escalation")
	// ErrGrantUsed means a single-use grant was already consumed.
	ErrGrantUsed = errors.New("escalation grant was already used")
	// ErrGrantMismatch means the grant belongs to another task or command.
	ErrGrantMismatch = errors.New("escalation grant belongs to another task or command")
)

// widerModes is the strictly-wider table. It is checked at execution time
// rather than exposed in a tool schema, so that a model cannot treat it as an
// enumerable switch.
var widerModes = map[Mode][]Mode{
	ModeStrict:   {ModeStandard, ModeNone},
	ModeStandard: {ModeNone},
	ModeNone:     nil,
}

// EscalationRequest is what an approver is asked to decide.
type EscalationRequest struct {
	TaskID        string `json:"taskId"`
	Command       string `json:"command"`
	CurrentMode   Mode   `json:"currentMode"`
	TargetMode    Mode   `json:"targetMode"`
	Justification string `json:"justification"`
}

// Approver decides escalation requests. Approval happens before execution and
// covers exactly one command.
type Approver interface {
	Approve(ctx context.Context, req EscalationRequest) (bool, error)
}

// ApproverFunc adapts a function to the Approver interface.
type ApproverFunc func(ctx context.Context, req EscalationRequest) (bool, error)

// Approve implements Approver.
func (f ApproverFunc) Approve(ctx context.Context, req EscalationRequest) (bool, error) {
	return f(ctx, req)
}

// Escalation is a single-use grant for one command.
type Escalation struct {
	mu      sync.Mutex
	taskID  string
	command string
	mode    Mode
	used    bool
}

// Mode returns the mode the grant applies.
func (e *Escalation) Mode() Mode { return e.mode }

// Command returns the command the grant covers.
func (e *Escalation) Command() string { return e.command }

// Used reports whether the grant was already consumed.
func (e *Escalation) Used() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.used
}

// RequestEscalation asks for a strictly wider mode for one command.
//
// The sequence is fixed: validate the request, ask the approver, and only
// then hand out a grant. A rejected request marks the command as denied, so
// that re-running it without a fresh grant is refused instead of quietly
// succeeding through another route.
func (t *Task) RequestEscalation(ctx context.Context, command string, target Mode, justification string) (*Escalation, error) {
	if strings.TrimSpace(command) == "" {
		return nil, errors.New("escalation needs a command")
	}
	if !target.Valid() {
		return nil, fmt.Errorf("invalid target mode %q", target)
	}

	current := t.handle.Mode()
	if !isStrictlyWider(current, target) {
		return nil, fmt.Errorf("%w (current %q, requested %q)", ErrEscalationNotWider, current, target)
	}
	if !usableJustification(justification) {
		return nil, ErrEscalationJustification
	}

	approver := t.runner.opts.Approver
	if approver == nil {
		return nil, ErrNoApprover
	}

	approved, err := approver.Approve(ctx, EscalationRequest{
		TaskID:        t.handle.ID(),
		Command:       command,
		CurrentMode:   current,
		TargetMode:    target,
		Justification: justification,
	})
	if err != nil {
		return nil, fmt.Errorf("approver failed: %w", err)
	}
	if !approved {
		if markErr := t.handle.MarkCommandDenied(command); markErr != nil {
			return nil, fmt.Errorf("%w (and recording the denial failed: %v)", ErrEscalationRejected, markErr)
		}
		return nil, ErrEscalationRejected
	}

	return &Escalation{taskID: t.handle.ID(), command: command, mode: target}, nil
}

// RunEscalated runs one command with a grant and waits for it.
func (t *Task) RunEscalated(ctx context.Context, grant *Escalation, req Request) (*Result, error) {
	job, err := t.StartEscalated(ctx, grant, req)
	if err != nil {
		return nil, err
	}
	return job.Wait(), nil
}

// StartEscalated runs one command with a grant in the background.
//
// The grant is consumed by this call: it covers exactly one command, and the
// task mode itself is unchanged afterwards.
func (t *Task) StartEscalated(ctx context.Context, grant *Escalation, req Request) (*Job, error) {
	if err := t.consumeGrant(grant, req.Command); err != nil {
		return nil, err
	}
	mode := grant.mode
	return t.start(ctx, req, &mode)
}

func (t *Task) consumeGrant(grant *Escalation, command string) error {
	if grant == nil {
		return errors.New("nil escalation grant")
	}
	if grant.taskID != t.handle.ID() || grant.command != command {
		return ErrGrantMismatch
	}
	grant.mu.Lock()
	if grant.used {
		grant.mu.Unlock()
		return ErrGrantUsed
	}
	grant.used = true
	grant.mu.Unlock()

	if err := t.handle.ClearCommandDenied(command); err != nil {
		return fmt.Errorf("clear denial: %w", err)
	}
	return nil
}

func isStrictlyWider(current, target Mode) bool {
	for _, candidate := range widerModes[current] {
		if candidate == target {
			return true
		}
	}
	return false
}

// usableJustification requires a real sentence: not a token, not a blank
// string. Schema-level validation cannot express this, so it is enforced
// here.
func usableJustification(justification string) bool {
	trimmed := strings.TrimSpace(justification)
	if len(trimmed) < 8 {
		return false
	}
	return strings.Contains(trimmed, " ")
}

// denialMarker is the single vocabulary a model sees when the boundary
// refuses an operation, regardless of which mechanism refused it.
func denialMarker(mode Mode) string {
	return fmt.Sprintf("[sandbox: denied under %s mode]", mode)
}
