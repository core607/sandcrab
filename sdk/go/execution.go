package sandcrab

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// NewID returns a random UUID. Journal durable volume IDs before creation.
func NewID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&15|64, b[8]&63|128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// ErrVolumeMissing signals confirmed absence on the selected installation.
var ErrVolumeMissing = errors.New("volume no longer exists")

// InputFile is a caller-authorized upload before command submission.
type InputFile struct {
	Path    string
	Data    []byte
	Replace bool
}

// Execution requests one command in a fresh offline session. The daemon
// chooses limits unless the caller lowers them. Set a deadline on the context.
type Execution struct {
	Profile                       OfflineProfile
	VolumeID, Command             string
	TTLMillis                     int
	Limits                        Limits
	CleanupTimeout                time.Duration
	Inputs                        []InputFile
	Capture                       []string
	MaxCaptureBytes, MaxFileBytes int
	OnCall                        func(context.Context, Call, SessionFiles) ([]byte, error)
}

// ExecutionResult releases snapshots only after verified success and cleanup.
// Prepared marks the completion of all input transfers. NotSubmitted means
// that the command was never admitted, not that prior file writes were undone.
type ExecutionResult struct {
	Prepared, NotSubmitted bool
	SessionRef, CommandRef Ref // Inspection only when teardown is unconfirmed.
	Run                    Run
	Files                  map[string][]byte
}

func (e Execution) validate() error {
	if strings.TrimSpace(e.Command) == "" || !utf8.ValidString(e.Command) || strings.ContainsRune(e.Command, 0) ||
		e.VolumeID != "" && !uuid.MatchString(e.VolumeID) || e.TTLMillis < 0 || e.Limits.OutputLimitBytes < 0 ||
		e.Limits.TimeoutMillis < 0 || e.CleanupTimeout < 0 || (e.OnCall != nil && !e.Profile.HostCalls) ||
		len(e.Capture) > 0 && (e.MaxFileBytes <= 0 || e.MaxCaptureBytes <= 0) {
		return errors.New("invalid execution request")
	}
	for _, f := range e.Inputs {
		if !validFile(f.Path) {
			return errors.New("invalid input path")
		}
	}
	for _, name := range e.Capture {
		if !validFile(name) {
			return errors.New("invalid capture path")
		}
	}
	return nil
}

func lower(asked, available int) int {
	if asked == 0 {
		return available
	}
	return min(asked, available)
}

// Execute never redispatches a command. On error, do not publish staged effects.
// A terminal refusal can also arrive as Run.Result.Executed=false with nil error.
func (c *Client) Execute(ctx context.Context, e Execution) (out ExecutionResult, err error) {
	out.NotSubmitted = true
	if err = e.validate(); err != nil {
		return
	}
	c = c.bounded()
	if e.VolumeID != "" {
		e.Profile.RequireVolumes = true
	}
	epoch, b, err := c.offline(ctx, e.Profile)
	if err != nil {
		return
	}
	for _, f := range e.Inputs {
		if len(f.Data) > b.TransferBytes {
			return out, errors.New("input exceeds profile transfer limit")
		}
	}
	session := Ref{NewID(), epoch}
	var cmd Ref
	if e.CleanupTimeout == 0 {
		e.CleanupTimeout = 12 * time.Second
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.CleanupTimeout)
		defer cancel()
		var teardown error
		if session.ID != "" {
			teardown = c.teardown(cleanup, session, cmd, e.VolumeID)
		}
		if teardown != nil {
			out.SessionRef, out.CommandRef = session, cmd
			err = errors.Join(err, fmt.Errorf("unconfirmed workspace teardown: %w", teardown))
		}
		if err == nil {
			err = ctx.Err()
		}
		if err != nil {
			out.Files = nil
		}
	}()
	_, err = c.OpenSession(ctx, SessionRequest{Ref: session, Profile: e.Profile.Name, VolumeID: e.VolumeID, TTLMillis: lower(e.TTLMillis, b.SessionTTLMillis)})
	if err != nil {
		if api, ok := err.(*APIError); ok && api.Code == "ID_CONFLICT" {
			// A terminal refusal for a colliding ID grants no ownership.
			session = Ref{}
			return
		}
		if e.VolumeID != "" && ctx.Err() == nil {
			var v volumeRecord
			if missing(c.do(ctx, "volumes/"+e.VolumeID, nil, &v), "VOLUME_NOT_FOUND") {
				err = ErrVolumeMissing
			}
		}
		return
	}
	files := SessionFiles{c, session, b.TransferBytes, ctx}
	for _, in := range e.Inputs {
		if err = files.Upload(ctx, in.Path, in.Data, in.Replace); err != nil {
			return
		}
	}
	out.Prepared = true
	e.Limits.TimeoutMillis = lower(e.Limits.TimeoutMillis, b.TimeoutMillis)
	e.Limits.OutputLimitBytes = lower(e.Limits.OutputLimitBytes, b.OutputLimitBytes)
	c.controlBytes += int64(min(64<<20, e.Limits.OutputLimitBytes)) * 6
	cmd = Ref{NewID(), epoch}
	out.NotSubmitted = false
	_, err = c.Exec(ctx, session, Command{ID: cmd.ID, Command: e.Command, Limits: e.Limits})
	if err != nil {
		if api, ok := err.(*APIError); ok {
			out.NotSubmitted = commandRefused(api)
			if out.NotSubmitted || api.Code == "ID_CONFLICT" {
				cmd = Ref{}
			}
		}
		return
	}
	if e.OnCall != nil {
		if err = files.dispatch(ctx, cmd, e.OnCall); err != nil {
			return
		}
	}
	out.Run, err = c.WaitRun(ctx, cmd)
	if err != nil {
		return
	}
	if out.Run.SessionID != session.ID || out.Run.Result == nil {
		return out, errors.New("invalid terminal command identity or result")
	}
	if out.Run.State != "succeeded" {
		return
	}
	r := out.Run.Result
	if r.ExitCode == nil || *r.ExitCode != 0 || r.Truncated || r.Executed != nil && !*r.Executed {
		return out, errors.New("inconsistent command success")
	}
	if len(e.Capture) > 0 {
		out.Files = make(map[string][]byte)
	}
	remaining := e.MaxCaptureBytes
	for _, name := range e.Capture {
		data, failure := files.Snapshot(ctx, name, min(remaining, e.MaxFileBytes))
		if failure != nil {
			return out, failure
		}
		remaining -= len(data)
		out.Files[name] = data
	}
	return
}

func (f SessionFiles) dispatch(ctx context.Context, ref Ref, fn func(context.Context, Call, SessionFiles) ([]byte, error)) error {
	d, err := NewDispatcher(f.client, ref, func(ctx context.Context, call Call) ([]byte, error) {
		scoped, cancel := context.WithCancel(ctx)
		defer cancel()
		files := f
		files.scope = scoped
		return fn(scoped, call, files)
	})
	if err != nil {
		return err
	}
	run, err := d.Drive(ctx)
	if err == nil && run.SessionID != f.session.ID {
		return errors.New("unexpected host call session")
	}
	return err
}

// Keep this list aligned with Service::session_command before insertion.
// A timeout or an unknown proxy response never proves non-admission.
func commandRefused(api *APIError) bool {
	switch api.Status {
	case 400:
		return api.Code == "INVALID_REQUEST" || api.Code == "PROFILE_LIMIT"
	case 404:
		return api.Code == "SESSION_NOT_FOUND"
	case 409:
		return api.Code == "SERVER_CHANGED" || api.Code == "SESSION_CHANGED" || api.Code == "SESSION_NOT_READY" ||
			api.Code == "STORAGE_USAGE_UNAVAILABLE" || api.Code == "STORAGE_LIMIT"
	case 429:
		return api.Code == "QUEUE_CAPACITY" || api.Code == "RESULT_CAPACITY"
	case 503:
		return api.Code == "STOPPING" || api.Code == "RUN_UNAVAILABLE"
	}
	return false
}

func (c *Client) teardown(ctx context.Context, s, cmd Ref, volumeID string) error {
	sessionErr := c.finishSession(ctx, s, volumeID)
	if missing(sessionErr, "SESSION_NOT_FOUND") {
		sessionErr = nil
	}
	if cmd.ID == "" {
		return sessionErr
	}
	run, runErr := c.GetRun(ctx, cmd)
	if runErr == nil {
		if run.SessionID != s.ID {
			return errors.Join(sessionErr, errors.New("cannot forget unrelated command"))
		}
		runErr = c.forget(ctx, "runs/"+cmd.ID+"/forget")
	}
	if missing(runErr, "RUN_NOT_FOUND") {
		runErr = nil
	}
	return errors.Join(sessionErr, runErr)
}

func (c *Client) finishSession(ctx context.Context, ref Ref, volumeID string) error {
	state, err := c.GetSession(ctx, ref)
	if err != nil {
		return err
	}
	if state.VolumeID != volumeID {
		return errors.New("cannot close session with unexpected volume")
	}
	path := "sessions/" + ref.ID
	state, err = c.session(ctx, path+"/close", struct{}{}, ref)
	for err == nil {
		if state.VolumeID != volumeID {
			return errors.New("session volume changed during close")
		}
		switch state.State {
		case "closed", "expired", "failed":
			return c.forget(ctx, path+"/forget")
		case "starting", "ready", "busy", "stopping":
		default:
			return errors.New("unexpected session state during close")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
		state, err = c.GetSession(ctx, ref)
	}
	return err
}
