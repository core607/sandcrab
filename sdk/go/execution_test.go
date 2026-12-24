package sandcrab

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExecutionOutcome(t *testing.T) {
	for _, mode := range []string{"ok", "capacity", "wrong-volume", "short-receipt", "refused", "queue-full", "timeout", "unknown", "missing-code", "conflict", "wrong-session", "queue-timeout", "lost", "cancel", "digest", "size", "epoch", "cleanup", "stopped"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var lock sync.Mutex
			var sid, rid, volume string
			var calls int
			var closed, forgot bool
			c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				lock.Lock()
				defer lock.Unlock()
				path := "/v1/sessions/" + sid
				run := "/v1/runs/" + rid
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/info":
					fmt.Fprint(w, testInfo)
				case "POST /v1/sessions":
					if mode == "capacity" {
						w.WriteHeader(429)
						fmt.Fprint(w, `{"error":{"code":"SESSION_CAPACITY"}}`)
						return
					}
					var s SessionRequest
					if json.UnmarshalRead(r.Body, &s) != nil || s.TTLMillis != 45000 || s.VolumeID != id || s.ServerID != server {
						t.Error(s)
					}
					sid = s.ID
					if mode == "wrong-volume" {
						s.VolumeID = handle
					}
					volume = s.VolumeID
					w.WriteHeader(202)
					fmt.Fprintf(w, `{"id":"%s","state":"ready","serverId":"%s","volumeId":"%s"}`, sid, server, s.VolumeID)
				case "GET /v1/volumes/" + id:
					fmt.Fprint(w, `{}`)
				case "PUT " + path + "/files":
					raw, _ := io.ReadAll(r.Body)
					if string(raw) != "source" || r.URL.Query().Get("path") != "in" || r.URL.Query().Get("replace") != "true" {
						t.Error("upload")
					}
					if mode == "short-receipt" {
						fmt.Fprint(w, `{}`)
						return
					}
					fmt.Fprintf(w, `{"path":"in","bytes":6,"sha256":"%s"}`, digest(raw))
				case "POST " + path + "/commands":
					calls++
					var command Command
					if json.UnmarshalRead(r.Body, &command) != nil || command.TimeoutMillis != 8000 || command.OutputLimitBytes != 8 {
						t.Error(command)
					}
					rid = command.ID
					if mode == "refused" {
						w.WriteHeader(409)
						fmt.Fprint(w, `{"error":{"code":"STORAGE_USAGE_UNAVAILABLE"}}`)
						return
					}
					if mode == "missing-code" {
						w.WriteHeader(429)
						fmt.Fprint(w, "{}")
						return
					}
					if mode == "timeout" || mode == "queue-full" {
						status := 429
						if mode == "timeout" {
							status = 408
						}
						w.WriteHeader(status)
						fmt.Fprint(w, `{"error":{"code":"QUEUE_CAPACITY"}}`)
						return
					}
					if mode == "unknown" || mode == "conflict" {
						code := "UPSTREAM"
						if mode == "conflict" {
							code = "ID_CONFLICT"
						}
						w.WriteHeader(409)
						fmt.Fprintf(w, `{"error":{"code":"%s"}}`, code)
						return
					}
					if mode == "cancel" {
						cancel()
					}
					w.WriteHeader(202)
					if mode == "lost" {
						fmt.Fprint(w, "{")
						return
					}
					fmt.Fprintf(w, `{"id":"%s","serverId":"%s","sessionId":"%s","state":"queued"}`, rid, server, sid)
				case "GET " + run:
					runSession := sid
					if mode == "wrong-session" {
						runSession = handle
					}
					state := `"state":"succeeded","result":{"exitCode":0}`
					if mode == "queue-timeout" {
						state = `"state":"refused","result":{"executed":false,"code":"QUEUE_TIMEOUT"}`
					}
					fmt.Fprintf(w, `{"id":"%s","serverId":"%s","sessionId":"%s",%s}`, rid, server, runSession, state)
				case "POST " + path + "/snapshot":
					if mode == "queue-timeout" {
						t.Error("captured refused command")
					}
					data := []byte{0, 255}
					w.Header().Set("X-Sandcrab-Server-Id", server)
					w.Header().Set("ETag", fmt.Sprintf("%q", digest(data)))
					if mode == "epoch" {
						w.Header().Set("X-Sandcrab-Server-Id", epoch)
					}
					if mode == "digest" {
						data[1]++
					}
					if mode == "size" {
						data = append(data, 0)
					}
					w.Write(data)
				case "GET " + path, "POST " + path + "/close":
					if r.Method == "POST" {
						closed = true
					}
					state := "ready"
					if closed {
						state = "closed"
					}
					fmt.Fprintf(w, `{"id":"%s","serverId":"%s","state":"%s","volumeId":"%s"}`, sid, server, state, volume)
				case "POST " + path + "/forget", "POST " + run + "/forget":
					if !closed {
						t.Error("forgot before closing")
					}
					if r.URL.Path == run+"/forget" {
						forgot = true
					}
					if mode == "stopped" {
						w.WriteHeader(503)
						fmt.Fprint(w, `{"error":{"code":"STOPPING"}}`)
						return
					}
					fmt.Fprintf(w, `{"forgotten":%t}`, mode != "cleanup")
				default:
					if mode == "capacity" && r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/v1/sessions/") {
						w.WriteHeader(404)
						fmt.Fprint(w, `{"error":{"code":"SESSION_NOT_FOUND"}}`)
						return
					}
					t.Error(r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			})
			result, err := c.Execute(ctx, Execution{
				Profile: offline, VolumeID: id, Command: "run", Limits: Limits{TimeoutMillis: 9999, OutputLimitBytes: 8},
				Inputs:  []InputFile{{Path: "in", Data: []byte("source"), Replace: true}},
				Capture: []string{"out"}, MaxFileBytes: 4, MaxCaptureBytes: 2,
			})
			lock.Lock()
			defer lock.Unlock()
			prepared := mode != "capacity" && mode != "wrong-volume" && mode != "short-receipt"
			unsubmitted := !prepared || mode == "refused" || mode == "queue-full"
			wantClose := mode != "capacity" && mode != "wrong-volume"
			wantForget := !unsubmitted && mode != "wrong-session" && mode != "conflict"
			if result.Prepared != prepared || result.NotSubmitted != unsubmitted || calls > 1 || closed != wantClose || forgot != wantForget {
				t.Fatal(result, err, closed, forgot, calls)
			}
			if mode == "stopped" && (result.SessionRef != (Ref{sid, server}) || result.CommandRef != (Ref{rid, server})) {
				t.Fatal("missing inspection references", result)
			}
			if mode == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if mode == "ok" {
				if err != nil || string(result.Files["out"]) != "\x00\xff" {
					t.Fatal(result, err)
				}
			} else if mode == "queue-timeout" {
				if err != nil || result.Run.State != "refused" || *result.Run.Result.Executed || result.Run.Result.Code != "QUEUE_TIMEOUT" || result.Files != nil {
					t.Fatal(result, err)
				}
			} else if err == nil || result.Files != nil {
				t.Fatal(result, err)
			}
		})
	}
}
