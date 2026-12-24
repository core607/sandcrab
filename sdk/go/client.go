// Package sandcrab provides a Unix socket client for Sandcrab's native API.
package sandcrab

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Client is safe for concurrent use. Supply deadlines through request contexts.
type Client struct {
	transport *http.Transport
	// A managed execution uses fresh IDs and a caller-bounded result size.
	controlBytes int64
}

// NewClient uses only the given operator-controlled Unix socket.
func NewClient(socket string) (*Client, error) {
	if !filepath.IsAbs(socket) {
		return nil, errors.New("absolute socket path required")
	}
	return &Client{transport: &http.Transport{
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 8 << 10,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		},
	}}, nil
}

// APIError carries an HTTP error returned by the daemon.
type APIError struct {
	Status int
	Code   string `json:"code"`
}

func (e *APIError) Error() string { return fmt.Sprintf("sandcrab HTTP %d: %s", e.Status, e.Code) }

// UncertainError means a mutation may have taken effect. Reconcile using the original identity.
type UncertainError struct {
	Path string
	Err  error
}

func (e *UncertainError) Error() string {
	return fmt.Sprintf("unknown outcome for POST %s: %v", e.Path, e.Err)
}

func (e *UncertainError) Unwrap() error { return e.Err }

func (c *Client) request(ctx context.Context, path string, body any) (*http.Response, error) {
	var in io.Reader
	method := http.MethodGet
	if body != nil {
		method = http.MethodPost
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		in = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://sandcrab/v1/"+path, in)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.roundTrip(req)
}

func (c *Client) roundTrip(req *http.Request) (*http.Response, error) {
	// A single round trip with a fresh connection avoids redirects and replay.
	res, err := c.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode/100 != 2 {
		defer res.Body.Close()
		var failure struct {
			Error APIError `json:"error"`
		}
		if err := json.UnmarshalRead(io.LimitReader(res.Body, 65536), &failure); err != nil {
			return nil, err
		}
		if failure.Error.Code == "" {
			return nil, errors.New("missing error code")
		}
		failure.Error.Status = res.StatusCode
		return nil, &failure.Error
	}
	return res, nil
}

func (c *Client) do(ctx context.Context, path string, body, out any) error {
	expected := 0
	if c.controlBytes > 0 {
		expected = http.StatusOK
		if body != nil && (path == "sessions" || strings.HasSuffix(path, "/commands")) {
			expected = http.StatusAccepted
		}
	}
	return c.receive(ctx, path, body, out, expected)
}

func (c *Client) receive(ctx context.Context, path string, body, out any, expected int) error {
	_, err := c.receiveStatus(ctx, path, body, out, expected)
	return err
}

func (c *Client) receiveStatus(ctx context.Context, path string, body, out any, expected int) (int, error) {
	res, err := c.request(ctx, path, body)
	status := 0
	if err == nil {
		defer res.Body.Close()
		status = res.StatusCode
		limit := int64(64 << 20)
		if c.controlBytes > 0 {
			limit = min(c.controlBytes, limit)
		}
		if expected != 0 && res.StatusCode != expected {
			err = fmt.Errorf("expected HTTP %d, got %d", expected, res.StatusCode)
		} else if res.ContentLength < 1 || res.ContentLength > limit {
			err = errors.New("invalid JSON response size")
		} else {
			err = json.UnmarshalRead(res.Body, out)
		}
	}
	if err != nil && body != nil {
		if _, ok := err.(*APIError); !ok {
			return status, &UncertainError{path, err}
		}
	}
	return status, err
}

type Info struct {
	Capabilities   []string `json:"capabilities"`
	APIVersion     int      `json:"apiVersion"`
	ServerID       string   `json:"serverId"`
	ReleaseVersion string   `json:"releaseVersion"`
	Limits         struct {
		MaxSandboxes uint32 `json:"maxSandboxes"`
	} `json:"limits"`
	Admission *struct {
		ActiveSandboxes uint32 `json:"activeSandboxes"`
		QueuedCommands  uint32 `json:"queuedCommands"`
	} `json:"admission"`
	Profiles map[string]profileFeatures `json:"profiles"`
}

type profileFeatures = struct {
	HostCalls          bool `json:"hostCalls"`
	ReduceHostMetadata bool `json:"reduceHostMetadata"`
}

func (c *Client) Info(ctx context.Context) (Info, error) {
	var info Info
	err := c.do(ctx, "info", nil, &info)
	return info, info.verify(err)
}

func (i Info) verify(err error) error {
	if err == nil && (i.APIVersion != 1 || !uuid.MatchString(i.ServerID)) {
		return errors.New("invalid server identity or API version")
	}
	return err
}

// Ref names a run or session in one server epoch. Choose a fresh ID before submission.
type Ref struct {
	ID       string `json:"id"`
	ServerID string `json:"serverId"`
}

func (r Ref) valid() bool { return uuid.MatchString(r.ID) && uuid.MatchString(r.ServerID) }

type Run struct {
	Ref
	State     string  `json:"state"`
	SessionID string  `json:"sessionId"`
	Result    *Result `json:"result"`
}

type Result struct {
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	ExitCode  *int   `json:"exitCode"`
	Truncated bool   `json:"truncated"`
	Code      string `json:"code"`
	Executed  *bool  `json:"executed"`
}

func (r Run) terminal() bool {
	switch r.State {
	case "succeeded", "failed", "cancelled", "timed_out", "output_limit", "resource_limit", "refused":
		return true
	}
	return false
}

type Session struct {
	Ref
	VolumeID        string `json:"volumeId"`
	State           string `json:"state"`
	Code            string `json:"code"`
	ExpiresAtMillis int64  `json:"expiresAtMillis"`
}

type SessionRequest struct {
	Ref
	Profile    string `json:"profile"`
	TTLMillis  int    `json:"ttlMillis,omitzero"`
	KeepResult bool   `json:"keepResult,omitzero"`
	VolumeID   string `json:"volumeId,omitempty"`
	TemplateID string `json:"templateId,omitempty"`
	RootFS     bool   `json:"rootfs,omitzero"`
}

type Limits struct {
	TimeoutMillis    int  `json:"timeoutMillis,omitzero"`
	OutputLimitBytes int  `json:"outputLimitBytes,omitzero"`
	KeepResult       bool `json:"keepResult,omitzero"`
}

type RunRequest struct {
	Ref
	Profile string   `json:"profile"`
	Command []string `json:"command"`
	Limits
}

// Command is a shell command in an existing session. ID identifies the new run.
type Command struct {
	ID      string `json:"id"`
	Command string `json:"command"`
	Limits
}

func recordError(path string, body any, ref Ref, actual Ref, state string, err error) error {
	if err != nil || (actual == ref && state != "") {
		return err
	}
	err = errors.New("missing state or record identity mismatch")
	if body != nil {
		return &UncertainError{path, err}
	}
	return err
}

func (c *Client) run(ctx context.Context, path string, body any, ref Ref) (Run, error) {
	if !ref.valid() {
		return Run{}, errors.New("invalid run identity")
	}
	var run Run
	err := c.do(ctx, path, body, &run)
	return run, recordError(path, body, ref, run.Ref, run.State, err)
}

// SubmitRun submits a finite command without waiting for completion.
func (c *Client) SubmitRun(ctx context.Context, req RunRequest) (Run, error) {
	return c.run(ctx, "runs", req, req.Ref)
}

// Exec submits one session command without waiting for completion.
func (c *Client) Exec(ctx context.Context, session Ref, cmd Command) (Run, error) {
	if !session.valid() {
		return Run{}, errors.New("invalid session identity")
	}
	body := struct {
		Command
		ServerID string `json:"serverId"`
	}{cmd, session.ServerID}
	path := "sessions/" + session.ID + "/commands"
	run, err := c.run(ctx, path, body, Ref{cmd.ID, session.ServerID})
	if err == nil && run.SessionID != session.ID {
		return Run{}, &UncertainError{path, errors.New("session identity mismatch")}
	}
	return run, err
}

func (c *Client) GetRun(ctx context.Context, ref Ref) (Run, error) {
	return c.run(ctx, "runs/"+ref.ID, nil, ref)
}

// CancelRun requests cancellation. An active session command can close its session.
func (c *Client) CancelRun(ctx context.Context, ref Ref) (Run, error) {
	if _, err := c.GetRun(ctx, ref); err != nil {
		return Run{}, err
	}
	return c.run(ctx, "runs/"+ref.ID+"/cancel", struct{}{}, ref)
}

// WaitRun returns terminal states, including failed commands. It never forgets the run.
func (c *Client) WaitRun(ctx context.Context, ref Ref) (Run, error) {
	for {
		run, err := c.GetRun(ctx, ref)
		if err != nil || run.terminal() {
			return run, err
		}
		if run.State != "running" && run.State != "queued" {
			return run, fmt.Errorf("unexpected or unconfirmed run state %q", run.State)
		}
		select {
		case <-ctx.Done():
			return run, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func (c *Client) session(ctx context.Context, path string, body any, ref Ref) (Session, error) {
	if !ref.valid() {
		return Session{}, errors.New("invalid session identity")
	}
	var s Session
	err := c.do(ctx, path, body, &s)
	return s, recordError(path, body, ref, s.Ref, s.State, err)
}

// OpenSession waits for readiness. The caller retains ownership on error.
func (c *Client) OpenSession(ctx context.Context, req SessionRequest) (Session, error) {
	s, err := c.session(ctx, "sessions", req, req.Ref)
	for err == nil && s.State == "starting" {
		select {
		case <-ctx.Done():
			return s, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
		s, err = c.GetSession(ctx, req.Ref)
	}
	if err == nil && s.VolumeID != req.VolumeID {
		err = errors.New("session volume mismatch")
	}
	if err == nil && s.State != "ready" {
		err = fmt.Errorf("session not ready: %s %s", s.State, s.Code)
	}
	return s, err
}

func (c *Client) GetSession(ctx context.Context, ref Ref) (Session, error) {
	return c.session(ctx, "sessions/"+ref.ID, nil, ref)
}

// CloseSession requests closure. Poll GetSession to confirm termination before forgetting.
func (c *Client) CloseSession(ctx context.Context, ref Ref) (Session, error) {
	if _, err := c.GetSession(ctx, ref); err != nil {
		return Session{}, err
	}
	return c.session(ctx, "sessions/"+ref.ID+"/close", struct{}{}, ref)
}

func (c *Client) ForgetRun(ctx context.Context, ref Ref) error {
	if _, err := c.GetRun(ctx, ref); err != nil {
		return err
	}
	return c.forget(ctx, "runs/"+ref.ID+"/forget")
}

func (c *Client) ForgetSession(ctx context.Context, ref Ref) error {
	if _, err := c.GetSession(ctx, ref); err != nil {
		return err
	}
	return c.forget(ctx, "sessions/"+ref.ID+"/forget")
}

func (c *Client) forget(ctx context.Context, path string) error {
	var receipt struct {
		Forgotten bool `json:"forgotten"`
	}
	if err := c.do(ctx, path, struct{}{}, &receipt); err != nil {
		return err
	}
	if !receipt.Forgotten {
		return &UncertainError{path, errors.New("invalid forget receipt")}
	}
	return nil
}
