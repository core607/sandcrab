package sandcrab

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
)

// Call carries untrusted bytes. ID is the daemon reply handle, RequestID the guest label.
type Call struct {
	ID            string `json:"id"`
	RequestID     string `json:"requestId"`
	RequestSHA256 string `json:"requestSha256"`
	Sequence      int    `json:"sequence"`
	Run           Ref    `json:"-"`
	Incarnation   string `json:"-"`
	Payload       []byte `json:"-"`
}

type Handler func(context.Context, Call) ([]byte, error)

type entry struct {
	digest    string
	sequence  int
	requestID string
	reply     []byte
	err       error
}

// Dispatcher remembers at most 64 handler outcomes for one run in this process.
// Reuse the same dispatcher for explicit recovery. Coordinate other observers externally.
type Dispatcher struct {
	client      *Client
	run         Ref
	handler     Handler
	driving     atomic.Bool
	incarnation string
	seen        map[string]*entry
}

func NewDispatcher(c *Client, run Ref, handler Handler) (*Dispatcher, error) {
	if c == nil || !run.valid() || handler == nil {
		return nil, errors.New("client, run identity and handler required")
	}
	return &Dispatcher{client: c, run: run, handler: handler, seen: make(map[string]*entry)}, nil
}

type frame struct {
	kind, incarnation, data string
	sequence                int
}

func nextFrame(s *bufio.Scanner) (frame, error) {
	fields := map[string]string{}
	size := 0
	for s.Scan() {
		line := s.Text()
		size += len(line) + 1
		if size > 131072 {
			return frame{}, errors.New("host call frame too large")
		}
		if line == "" {
			if len(fields) == 0 {
				size = 0
				continue
			}
			id, n, ok := strings.Cut(fields["id"], ":")
			seq, err := strconv.Atoi(n)
			if !ok || len(fields) != 3 || fields["event"] == "" || fields["data"] == "" ||
				!uuid.MatchString(id) || err != nil || strconv.Itoa(seq) != n || seq < 0 || seq > 64 {
				return frame{}, errors.New("invalid host call frame")
			}
			return frame{fields["event"], id, fields["data"], seq}, nil
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if _, exists := fields[key]; exists || !ok {
			return frame{}, errors.New("invalid host call event field")
		}
		fields[key] = strings.TrimPrefix(value, " ")
	}
	if err := s.Err(); err != nil {
		return frame{}, err
	}
	return frame{}, io.ErrUnexpectedEOF
}

// Drive observes until a validated terminal summary (without output). It never
// cancels, reconnects or forgets a run. A stream error leaves completion unknown.
func (d *Dispatcher) Drive(ctx context.Context) (Run, error) {
	if !d.driving.CompareAndSwap(false, true) {
		return Run{}, errors.New("already observing calls")
	}
	defer d.driving.Store(false)
	res, err := d.client.request(ctx, "runs/"+d.run.ID+"/calls/events", nil)
	if err != nil {
		return Run{}, err
	}
	defer res.Body.Close()
	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(nil, 131073)
	first, err := nextFrame(scanner)
	if err != nil {
		return Run{}, err
	}
	var state struct {
		ID       string `json:"runId"`
		ServerID string `json:"serverId"`
	}
	if first.kind != "state" || first.sequence != 0 || json.Unmarshal([]byte(first.data), &state) != nil ||
		state.ID != d.run.ID || state.ServerID != d.run.ServerID ||
		(d.incarnation != "" && d.incarnation != first.incarnation) {
		return Run{}, errors.New("invalid initial host call state")
	}
	d.incarnation = first.incarnation
	last := 0
	for {
		event, err := nextFrame(scanner)
		if err != nil {
			return Run{}, err
		}
		if event.incarnation != d.incarnation || event.sequence < last {
			return Run{}, errors.New("host call cursor mismatch")
		}
		switch event.kind {
		case "call":
			if event.sequence <= last {
				return Run{}, errors.New("non-increasing host call cursor")
			}
			if err := d.reply(ctx, event); err != nil {
				return Run{}, err
			}
			last = event.sequence
		case "result":
			var result struct {
				Run   Run `json:"run"`
				Calls struct {
					Closed bool `json:"closed"`
				} `json:"calls"`
			}
			if err := json.Unmarshal([]byte(event.data), &result); err != nil {
				return Run{}, err
			}
			if !result.Calls.Closed || result.Run.Ref != d.run || !result.Run.terminal() {
				return Run{}, errors.New("invalid host call terminal state")
			}
			return result.Run, nil
		case "error":
			var e APIError
			if err := json.Unmarshal([]byte(event.data), &e); err != nil {
				return Run{}, err
			}
			return Run{}, fmt.Errorf("host call observation failed: %s", e.Code)
		default:
			return Run{}, errors.New("unexpected host call event")
		}
	}
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func (d *Dispatcher) reply(ctx context.Context, event frame) error {
	var request struct {
		Call
		Base64 *string `json:"base64"`
		State  string  `json:"state"`
	}
	if err := json.Unmarshal([]byte(event.data), &request); err != nil {
		return err
	}
	c := request.Call
	if request.State != "pending" || request.Base64 == nil || c.Sequence != event.sequence ||
		!uuid.MatchString(c.ID) || !uuid.MatchString(c.RequestID) || c.ID == c.RequestID {
		return errors.New("invalid host call identity")
	}
	raw := *request.Base64
	data, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil || len(data) > 65536 || base64.StdEncoding.EncodeToString(data) != raw || digest(data) != c.RequestSHA256 {
		return errors.New("invalid host call payload")
	}
	c.Run, c.Incarnation, c.Payload = d.run, d.incarnation, data
	if err := ctx.Err(); err != nil {
		return err
	}
	e := d.seen[c.ID]
	if e == nil {
		if len(d.seen) >= 64 {
			return errors.New("too many host calls")
		}
		for _, known := range d.seen {
			if known.sequence == c.Sequence || known.requestID == c.RequestID {
				return errors.New("conflicting host call identity")
			}
		}
		// Record intent first so even a recovered panic cannot cause a second invocation.
		e = &entry{digest: c.RequestSHA256, sequence: c.Sequence, requestID: c.RequestID, err: errors.New("unknown handler outcome")}
		d.seen[c.ID] = e
		reply, err := d.handler(ctx, c)
		if err == nil && len(reply) > 65536 {
			err = errors.New("reply exceeds 64 KiB")
		}
		e.err = err
		if err == nil {
			e.reply = bytes.Clone(reply)
		}
	} else if e.digest != c.RequestSHA256 || e.sequence != c.Sequence || e.requestID != c.RequestID {
		return errors.New("conflicting host call replay")
	}
	if e.err != nil {
		return e.err
	}
	var receipt struct {
		Call
		State       string `json:"state"`
		ReplySHA256 string `json:"replySha256"`
	}
	path := "runs/" + d.run.ID + "/calls/" + c.ID + "/reply"
	if err := d.client.do(ctx, path, map[string]string{"base64": base64.StdEncoding.EncodeToString(e.reply)}, &receipt); err != nil {
		return err
	}
	if receipt.State != "replied" || receipt.ID != c.ID || receipt.RequestID != c.RequestID ||
		receipt.RequestSHA256 != c.RequestSHA256 || receipt.Sequence != c.Sequence || receipt.ReplySHA256 != digest(e.reply) {
		return &UncertainError{path, errors.New("invalid host reply receipt")}
	}
	return nil
}
