package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sc "github.com/core607/sandcrab/sdk/go"
	"github.com/core607/sandcrab/sdk/go/manager"
)

func pairCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func pairID() string {
	var id [16]byte
	rand.Read(id[:])
	id[6], id[8] = id[6]&15|64, id[8]&63|128
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func pairTransport(socket string) *http.Transport {
	return &http.Transport{DisableCompression: true, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}
}

// Interrupt only the test caller's private endpoint after a real admission.
func pairFault(t *testing.T, path, target string) *atomic.Bool {
	l, err := net.Listen("unix", path)
	pairCheck(t, err)
	var offline atomic.Bool
	proxy := httputil.ReverseProxy{
		Transport: pairTransport(target),
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL.Scheme, r.Out.URL.Host = "http", "sandcrab" },
		ModifyResponse: func(r *http.Response) error {
			if r.Request.Method == "POST" && r.Request.URL.Path == "/v1/runs" && r.StatusCode == 202 {
				offline.Store(true)
				r.Body.Close()
				panic(http.ErrAbortHandler)
			}
			return nil
		},
	}
	server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if offline.Load() {
			panic(http.ErrAbortHandler)
		}
		proxy.ServeHTTP(w, r)
	})}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	return &offline
}

type pairNode struct {
	*sc.Client
	manager.Route
	t    *testing.T
	ctx  context.Context
	wire *http.Transport
}

type pairJSON = map[string]any

func (n pairNode) request(path string, body pairJSON) *http.Response {
	n.t.Helper()
	var input io.Reader
	method := "GET"
	if body != nil {
		raw, err := json.Marshal(body)
		pairCheck(n.t, err)
		input, method = bytes.NewReader(raw), "POST"
	}
	r, err := http.NewRequestWithContext(n.ctx, method, "http://sandcrab/v1/"+path, input)
	pairCheck(n.t, err)
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	res, err := n.wire.RoundTrip(r)
	pairCheck(n.t, err)
	return res
}

func (n pairNode) json(path string, body pairJSON, want int) pairJSON {
	n.t.Helper()
	res := n.request(path, body)
	defer res.Body.Close()
	var data pairJSON
	pairCheck(n.t, json.UnmarshalRead(io.LimitReader(res.Body, 1<<20), &data))
	if res.StatusCode != want {
		n.t.Fatalf("%s: HTTP %d %v", path, res.StatusCode, data)
	}
	return data
}

func (n pairNode) streamAndCancel(ref sc.Ref) {
	t := n.t
	res := n.request("runs/"+ref.ID+"/events", nil)
	defer res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.Status)
	}
	lines := bufio.NewScanner(res.Body)
	var event string
	var started, cancelled bool
	var output []byte
	for lines.Scan() {
		if kind, ok := strings.CutPrefix(lines.Text(), "event:"); ok {
			event = strings.TrimSpace(kind)
		}
		raw, ok := strings.CutPrefix(lines.Text(), "data:")
		if !ok {
			continue
		}
		var data struct {
			sc.Ref
			State  string `json:"state"`
			Output []byte `json:"base64"`
			Offset int    `json:"offset"`
		}
		pairCheck(t, json.Unmarshal([]byte(raw), &data))
		switch event {
		case "state":
			if data.Ref != ref {
				t.Fatal("wrong stream identity")
			}
			started = true
		case "stdout":
			if !started || data.Offset != len(output) {
				t.Fatal("unexpected output offset")
			}
			output = append(output, data.Output...)
			if string(output) == "live\n" {
				_, err := n.CancelRun(n.ctx, ref)
				pairCheck(t, err)
				cancelled = true
			}
		case "result":
			if !cancelled || data.Ref != ref || data.State != "cancelled" {
				t.Fatal("missing live output or cancellation", data)
			}
			return
		case "error":
			t.Fatal(raw)
		}
	}
	t.Fatal("incomplete stream", lines.Err())
}

func (n pairNode) reply(ref sc.Ref) {
	t := n.t
	first, interrupt := context.WithCancel(n.ctx)
	defer interrupt()
	var handle string
	effects := 0
	d, err := sc.NewDispatcher(n.Client, ref, func(_ context.Context, call sc.Call) ([]byte, error) {
		if call.Run != ref || string(call.Payload) != "ask" {
			return nil, errors.New("unexpected call")
		}
		handle = call.ID
		effects++
		interrupt() // Lose the observation after handling but before replying.
		return []byte("B"), nil
	})
	pairCheck(t, err)
	if _, err = d.Drive(first); err == nil || effects != 1 {
		t.Fatal("missing interruption", err)
	}
	_, err = d.Drive(n.ctx)
	pairCheck(t, err)
	path := "runs/" + ref.ID + "/calls/" + handle + "/reply"
	receipt := n.json(path, pairJSON{"base64": "Qg=="}, 200)
	if effects != 1 || receipt["id"] != handle || receipt["state"] != "replied" {
		t.Fatal("duplicate effect or wrong receipt")
	}
	conflict := n.json(path, pairJSON{"base64": "QQ=="}, 409)
	if conflict["error"].(pairJSON)["code"] != "CALL_REPLY_CONFLICT" {
		t.Fatal(conflict)
	}
}

func (n pairNode) workspace(state string) pairJSON {
	for {
		w := n.json("workspaces/"+n.ID, nil, 200)
		if w["state"] == state {
			return w
		}
		if w["state"] == "failed" {
			n.t.Fatal(w)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (n pairNode) writeOwner(command, owner string) string {
	path := "workspaces/" + n.ID
	n.json(path, pairJSON{"profile": n.Profile}, 202)
	w := n.workspace("ready")
	ref := sc.Ref{ID: pairID(), ServerID: n.ServerID}
	run := n.json(path+"/commands", pairJSON{
		"id": ref.ID, "serverId": ref.ServerID, "generation": w["generation"], "submissionWindow": w["submissionWindow"],
		"command": "test ! -e owner && " + command + " > owner && cat owner", "keepResult": true,
	}, 202)
	if run["id"] != ref.ID || run["serverId"] != ref.ServerID {
		n.t.Fatal(run)
	}
	if owner == "B" {
		n.reply(ref)
	}
	result, err := n.WaitRun(n.ctx, ref)
	pairCheck(n.t, err)
	if result.State != "succeeded" || result.Result == nil || result.Result.Stdout != owner {
		n.t.Fatal(result.Result)
	}
	pairCheck(n.t, n.ForgetRun(n.ctx, ref))
	return w["generation"].(string)
}

func (n pairNode) removeWorkspace(own, foreign string) {
	path := "workspaces/" + n.ID
	conflict := n.json(path+"/delete", pairJSON{"generation": foreign}, 409)
	if conflict["error"].(pairJSON)["code"] != "WORKSPACE_CHANGED" {
		n.t.Fatal(conflict)
	}
	body := pairJSON{"generation": own}
	n.json(path+"/delete", body, 202)
	n.workspace("deleted")
	n.json(path+"/forget", body, 200)
}

// TestNativePair requires two fresh, disposable, storage-enabled installations
// with the python host-call profile. The private state directory must be empty.
func TestNativePair(t *testing.T) {
	a, b, root := os.Getenv("SANDCRAB_PAIR_A"), os.Getenv("SANDCRAB_PAIR_B"), os.Getenv("SANDCRAB_PAIR_STATE")
	if a == "" && b == "" && root == "" {
		t.Skip("requires two disposable nodes")
	}
	entries, err := os.ReadDir(root)
	pairCheck(t, err)
	if len(entries) != 0 || a == b || !filepath.IsAbs(a) || !filepath.IsAbs(b) {
		t.Fatal("expected two sockets and fresh state")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	nodes := []manager.Node{
		{ID: "a", Socket: filepath.Join(root, "a"), Profile: "python"},
		{ID: "b", Socket: b, Profile: "python", Drain: true},
	}
	open := func() *manager.Manager {
		m, err := manager.New(root, nodes, 3*time.Second)
		pairCheck(t, err)
		return m
	}
	m := open()
	offline := pairFault(t, nodes[0].Socket, a)
	k1 := manager.Key{Tenant: "one", Workspace: "same"}
	k2 := manager.Key{Tenant: "two", Workspace: "same"}
	if _, err = m.Resolve(ctx, k1, manager.Requirements{Isolation: "vm"}); err == nil {
		t.Fatal("VM fell back")
	}
	fixture, err := m.Heartbeat(ctx, "a")
	pairCheck(t, err)
	need := manager.Requirements{Isolation: "native", Offline: true, Release: fixture.ReleaseVersion,
		HostCalls: true, Capabilities: []string{"calls", "events", "workspaces"}}
	bind := func(k manager.Key) pairNode {
		r, err := m.Resolve(ctx, k, need)
		pairCheck(t, err)
		c, err := sc.NewClient(r.Socket)
		pairCheck(t, err)
		return pairNode{c, r, t, ctx, pairTransport(r.Socket)}
	}
	x := bind(k1)
	nodes[0].Drain, nodes[1].Drain = true, false
	m = open()
	y := bind(k2)
	if !x.Created || !y.Created || x.NodeID != "a" || y.NodeID != "b" || x.ID == y.ID || x.ServerID == y.ServerID {
		t.Fatal("expected distinct placements")
	}
	for _, n := range []pairNode{x, y} {
		for path, field := range map[string]string{"runs": "ids", "sessions": "ids", "volumes": "volumes"} {
			rows, ok := n.json(path, nil, 200)[field].([]any)
			if !ok || len(rows) > 0 {
				t.Fatalf("expected disposable installation with empty %s", path)
			}
		}
	}
	t.Log("Two empty nodes, distinct epochs and scoped keys, drain respected, VM refused")
	y.exerciseExecution()
	ref := sc.Ref{ID: pairID(), ServerID: x.ServerID}
	_, err = x.SubmitRun(ctx, sc.RunRequest{
		Ref: ref, Profile: x.Profile, Limits: sc.Limits{KeepResult: true},
		Command: []string{"python3", "-c", "import time;print('live',flush=True);time.sleep(60)"},
	})
	var uncertain *sc.UncertainError
	if !offline.Load() || !errors.As(err, &uncertain) {
		t.Fatal("expected lost admission receipt", err)
	}
	if _, err = open().Resolve(ctx, k1, need); err == nil {
		t.Fatal("offline key moved")
	}
	var missing *sc.APIError
	if _, err = y.GetRun(ctx, ref); !errors.As(err, &missing) || missing.Status != 404 || missing.Code != "RUN_NOT_FOUND" {
		t.Fatal("wrong node should not know the run", err)
	}
	offline.Store(false)
	m = open()
	recovered := bind(k1)
	if recovered.Created || recovered.Binding != x.Binding || recovered.ServerID != ref.ServerID {
		t.Fatal("lost original binding")
	}
	if _, err = recovered.CancelRun(ctx, sc.Ref{ID: ref.ID, ServerID: y.ServerID}); err == nil {
		t.Fatal("stale epoch accepted")
	}
	recovered.streamAndCancel(ref)
	result, err := recovered.WaitRun(ctx, ref)
	pairCheck(t, err)
	if result.State != "cancelled" {
		t.Fatal(result)
	}
	pairCheck(t, recovered.ForgetRun(ctx, ref))
	t.Log("Lost admission receipt, recovered the original ID, observed live output and confirmed cancellation")
	one := recovered.writeOwner("printf A", "A")
	two := y.writeOwner("printf ask | sandcrab call -", "B")
	recovered.removeWorkspace(one, two)
	y.removeWorkspace(two, one)
	pairCheck(t, m.Retire(k1, x.Route))
	pairCheck(t, m.Retire(k2, y.Route))
	t.Log("Isolated workspace generations and confirmed one host effect across repeated replies")
}

// A complete offline command through the independent consumer and a real private link.
func (n pairNode) exerciseExecution() {
	info, err := n.Info(n.ctx)
	pairCheck(n.t, err)
	p := sc.OfflineProfile{Name: n.Profile, Release: info.ReleaseVersion, HostCalls: true}
	v, err := n.CreateVolume(n.ctx, p, sc.NewID())
	pairCheck(n.t, err)
	if v.ByteLimit <= 0 || v.InodeLimit <= 0 {
		n.t.Fatal("invalid node defaults")
	}
	if _, err := n.CreateVolume(n.ctx, p, v.ID); !errors.Is(err, sc.ErrVolumeExists) {
		n.t.Fatal("volume replay granted ownership", err)
	}
	var calls int
	result, err := n.Execute(n.ctx, sc.Execution{
		Profile: p, VolumeID: v.ID, Command: "printf ask | sandcrab call - && cat out >done",
		Inputs:  []sc.InputFile{{Path: "nested/in", Data: []byte("42")}},
		Capture: []string{"done"}, MaxFileBytes: 16, MaxCaptureBytes: 16,
		OnCall: func(ctx context.Context, c sc.Call, f sc.SessionFiles) ([]byte, error) {
			calls++
			data, err := f.Snapshot(ctx, "nested/in", 16)
			if err != nil {
				return nil, err
			}
			if string(c.Payload) != "ask" || string(data) != "42" {
				return nil, errors.New("wrong call or input")
			}
			return []byte("reply"), f.Upload(ctx, "out", data, false)
		},
	})
	pairCheck(n.t, err)
	if calls != 1 || !result.Prepared || result.NotSubmitted || result.Run.State != "succeeded" ||
		result.Run.Result.Stdout != "reply" || string(result.Files["done"]) != "42" {
		n.t.Fatal(result)
	}
	wrong := v
	wrong.InodeLimit++
	if n.DeleteVolume(n.ctx, wrong) == nil {
		n.t.Fatal("deleted with a conflicting receipt")
	}
	again, err := n.Execute(n.ctx, sc.Execution{Profile: p, VolumeID: v.ID, Command: "cat done"})
	pairCheck(n.t, err)
	if again.Run.State != "succeeded" || again.Run.Result.Stdout != "42" {
		n.t.Fatal(again)
	}
	pairCheck(n.t, n.DeleteVolume(n.ctx, v))
	pairCheck(n.t, n.DeleteVolume(n.ctx, v))
	n.t.Log("Offline execution, file callback, volume recovery and verified retirement passed")
}
