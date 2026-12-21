package sandcrab

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	id     = "10000000-0000-4000-8000-000000000001"
	server = "10000000-0000-4000-8000-000000000002"
	epoch  = "10000000-0000-4000-8000-000000000003"
	handle = "10000000-0000-4000-8000-000000000004"
	guest  = "10000000-0000-4000-8000-000000000005"
)

func fixture(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s := http.Server{Handler: h}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	c, err := NewClient(socket)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNoRepost(t *testing.T) {
	var calls atomic.Int32
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/runs" || !strings.Contains(string(raw), `"command":["date"]`) {
			t.Error(string(raw))
		}
		fmt.Fprint(w, `{"id":`)
	})
	_, err := c.SubmitRun(t.Context(), RunRequest{Ref: Ref{id, server}, Profile: "default", Command: []string{"date"}})
	var uncertain *UncertainError
	if !errors.As(err, &uncertain) || calls.Load() != 1 {
		t.Fatal(err)
	}
}

func event(kind string, n int, data string) string {
	return fmt.Sprintf("id: %s:%d\nevent: %s\ndata: %s\n\n", epoch, n, kind, data)
}

var initial = event("state", 0, fmt.Sprintf(`{"runId":"%s","serverId":"%s"}`, id, server))
var terminal = event("result", 1, fmt.Sprintf(`{"run":{"id":"%s","serverId":"%s","state":"succeeded"},"calls":{"closed":true}}`, id, server))

func pending(payload string) string {
	return event("call", 1, fmt.Sprintf(`{"id":"%s","requestId":"%s","sequence":1,"state":"pending","base64":"%s","requestSha256":"%s"}`, handle, guest, base64.StdEncoding.EncodeToString([]byte(payload)), digest([]byte(payload))))
}

func TestRecovery(t *testing.T) {
	var streams, replies atomic.Int32
	payload := strings.Repeat("x", 65536)
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/runs/" + id + "/calls/events":
			n := streams.Add(1)
			fmt.Fprint(w, initial, ": keep-alive\n\n")
			w.(http.Flusher).Flush()
			if n == 3 {
				fmt.Fprint(w, pending("different"))
				return
			}
			fmt.Fprint(w, pending(payload), terminal)
		case "/v1/runs/" + id + "/calls/" + handle + "/reply":
			raw, _ := io.ReadAll(r.Body)
			if string(raw) != `{"base64":"b2s="}` {
				t.Error(string(raw))
			}
			if replies.Add(1) == 1 {
				fmt.Fprint(w, `{}`)
				return
			}
			fmt.Fprintf(w, `{"id":"%s","requestId":"%s","sequence":1,"state":"replied","requestSha256":"%s","replySha256":"%s"}`, handle, guest, digest([]byte(payload)), digest([]byte("ok")))
		default:
			t.Error(r.URL.Path)
		}
	})
	called := 0
	d, err := NewDispatcher(c, Ref{id, server}, func(ctx context.Context, call Call) ([]byte, error) {
		called++
		if string(call.Payload) != payload || call.Incarnation != epoch || call.ID != handle || call.Run != (Ref{id, server}) {
			t.Fatal("incorrect call binding")
		}
		return []byte("ok"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Drive(t.Context()); err == nil || replies.Load() != 1 {
		t.Fatal("lost reply should be uncertain")
	}
	if result, err := d.Drive(t.Context()); err != nil || result.State != "succeeded" {
		t.Fatal(result, err)
	}
	if _, err := d.Drive(t.Context()); err == nil || called != 1 || replies.Load() != 2 {
		t.Fatal("changed replay accepted")
	}
}

func TestRejectStream(t *testing.T) {
	call := pending("x")
	for _, frames := range []string{
		call, initial, strings.Replace(initial, server, id, 1) + call, strings.Replace(initial, id, server, 1) + call,
		initial + strings.Replace(call, epoch, id, 1), initial + strings.Replace(call, handle, guest, 1),
		initial + strings.Replace(call, "eA==", "eQ==", 1), initial + strings.Replace(call, "eA==", "eA=", 1),
		initial + strings.Replace(call, ":1", ":2", 1), initial + pending(strings.Repeat("a", 65537)),
		initial + strings.Replace(terminal, "true", "false", 1), initial + strings.TrimSuffix(terminal, "\n"),
	} {
		c := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, frames) })
		d, _ := NewDispatcher(c, Ref{id, server}, func(context.Context, Call) ([]byte, error) { t.Fatal("unexpected effect"); return nil, nil })
		if _, err := d.Drive(t.Context()); err == nil {
			t.Fatal("accepted invalid stream")
		}
	}
}

func TestHandlerErrorIsRemembered(t *testing.T) {
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, initial, pending("x")) })
	called := 0
	outcome := errors.New("unconfirmed")
	d, _ := NewDispatcher(c, Ref{id, server}, func(context.Context, Call) ([]byte, error) { called++; return nil, outcome })
	for range 2 {
		if _, err := d.Drive(t.Context()); !errors.Is(err, outcome) || called != 1 {
			t.Fatal(err, called)
		}
	}
}

func TestSessionBinding(t *testing.T) {
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/sessions/"+id+"/commands" || string(raw) != fmt.Sprintf(`{"id":"%s","command":"echo hi","keepResult":true,"serverId":"%s"}`, handle, server) {
			t.Error(r.URL.Path, string(raw))
		}
		fmt.Fprintf(w, `{"id":"%s","serverId":"%s","sessionId":"%s","state":"running"}`, handle, server, id)
	})
	cmd := Command{ID: handle, Command: "echo hi", Limits: Limits{KeepResult: true}}
	if _, err := c.Exec(t.Context(), Ref{id, server}, cmd); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(t.Context(), Ref{"../runs", server}, cmd); err == nil {
		t.Fatal("accepted invalid session id")
	}
}

func TestRecordIdentity(t *testing.T) {
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Error("mutation despite changed epoch")
		}
		fmt.Fprintf(w, `{"id":"%s","serverId":"%s","state":"running"}`, id, epoch)
	})
	if _, err := c.CancelRun(t.Context(), Ref{id, server}); err == nil {
		t.Fatal("accepted stale epoch")
	}
}

func TestInfoCapabilities(t *testing.T) {
	c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"apiVersion":1,"serverId":"%s","capabilities":["runs","volumes"]}`, server)
	})
	info, err := c.Info(t.Context())
	if err != nil || strings.Join(info.Capabilities, ",") != "runs,volumes" {
		t.Fatal(info, err)
	}
}
