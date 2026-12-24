package manager_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/core607/sandcrab/sdk/go/manager"
)

var (
	key = manager.Key{Tenant: "../tenant", Workspace: "disk"}
	req = manager.Requirements{Isolation: "native", HostCalls: true, ReduceHostMetadata: true, Capabilities: []string{"volumes"}}
)

func node(t *testing.T, name string, epoch *atomic.Int32) manager.Node {
	return loaded(t, name, epoch, nil)
}

func loaded(t *testing.T, name string, epoch *atomic.Int32, response *atomic.Value) manager.Node {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	s := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/v1/info" {
			t.Error(r.Method, r.URL)
		}
		n := epoch.Load()
		if n < 0 {
			<-r.Context().Done()
			return
		}
		stats := ""
		if response != nil {
			stats = response.Load().(string)
		}
		fmt.Fprintf(w, `{"apiVersion":1,%s"serverId":"00000000-0000-4000-8000-%012d",
			"profiles":{"trusted":{"hostCalls":true,"reduceHostMetadata":%t}},"capabilities":["volumes"]}`, stats, n, n != 0)
	})}
	go s.Serve(l)
	t.Cleanup(func() { s.Close() })
	return manager.Node{ID: name, Socket: socket, Profile: "trusted"}
}

func store(t *testing.T) string {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	return root
}

func open(t *testing.T, root string, nodes ...manager.Node) *manager.Manager {
	t.Helper()
	m, err := manager.New(root, nodes, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRouting(t *testing.T) {
	ctx, root := t.Context(), store(t)
	var x, y atomic.Int32
	x.Store(1)
	a, b := node(t, "a", &x), node(t, "b", &y)
	m := open(t, root, a, b)
	for _, need := range []manager.Requirements{{Isolation: "vm"}, {}, {Isolation: "native", Capabilities: []string{"unknown"}}} {
		if _, err := m.Resolve(ctx, key, need); err == nil {
			t.Fatal("unsupported requirement accepted")
		}
	}
	if _, err := m.Lookup(ctx, key, req); !errors.Is(err, manager.ErrUnbound) {
		t.Fatal(err)
	}
	r, err := m.Resolve(ctx, key, req)
	if err != nil || r.NodeID != a.ID || !r.Created || r.ServerID != r.InitialServerID {
		t.Fatal(r, err)
	}
	a.Drain = true
	y.Store(2)
	m = open(t, root, b, a)
	another := manager.Key{Tenant: "another", Workspace: key.Workspace}
	other, err := m.Resolve(ctx, another, req)
	if err != nil || other.NodeID != b.ID || other.ID == r.ID {
		t.Fatal(other, err)
	}
	x.Store(3)
	again, err := m.Lookup(ctx, key, req)
	if err != nil || again.Binding != r.Binding || again.ServerID == r.ServerID || again.Created {
		t.Fatal(again, err)
	}
	x.Store(0)
	if _, err := m.Resolve(ctx, key, req); err == nil {
		t.Fatal("lost profile capability")
	}
	if _, err := open(t, root, b).Resolve(ctx, key, req); err == nil {
		t.Fatal("removed node replaced")
	}
	if m.Retire(key, other) == nil || m.Retire(key, r) != nil || m.Retire(key, r) != nil {
		t.Fatal("wrong retirement identity or repeat")
	}
	if _, err := open(t, root, b).Resolve(ctx, key, req); !errors.Is(err, manager.ErrRetired) {
		t.Fatal(err)
	}
}

func TestConcurrentManagers(t *testing.T) {
	ctx := t.Context()
	if root := os.Getenv("PIN_TEST_ROOT"); root != "" {
		a, b := manager.Node{ID: "a"}, manager.Node{ID: "b"}
		for _, n := range []*manager.Node{&a, &b} {
			n.Socket, n.Profile, n.Drain = os.Getenv(n.ID), "trusted", os.Getenv("DRAIN") == n.ID
		}
		r, err := open(t, root, a, b).Resolve(ctx, key, req)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.MarshalWrite(os.Stdout, r); err != nil {
			t.Fatal(err)
		}
		fmt.Println()
		return
	}
	root := store(t)
	var x, y atomic.Int32
	x.Store(1)
	y.Store(2)
	a, b := node(t, "a", &x), node(t, "b", &y)
	results := make(chan manager.Route, 6)
	for i := range cap(results) {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestConcurrentManagers$")
		cmd.Env = []string{"PIN_TEST_ROOT=" + root, "a=" + a.Socket, "b=" + b.Socket, "DRAIN=" + []string{"a", "b"}[i%2]}
		go func() {
			out, err := cmd.CombinedOutput()
			line, _, _ := bytes.Cut(out, []byte("\n"))
			var r manager.Route
			if err != nil || json.Unmarshal(line, &r) != nil {
				t.Errorf("child: %v %s", err, out)
			}
			results <- r
		}()
	}
	var winner manager.Binding
	created := 0
	for i := range cap(results) {
		r := <-results
		if i > 0 && r.Binding != winner {
			t.Error("multiple bindings")
		}
		winner = r.Binding
		if r.Created {
			created++
		}
	}
	if created != 1 {
		t.Fatal(created)
	}
	if err := os.WriteFile(filepath.Join(root, winner.ID), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := open(t, root, a, b).Resolve(ctx, key, req); err == nil {
		t.Fatal("replaced unreadable binding")
	}
}

func TestBindingFiles(t *testing.T) {
	ctx, root := t.Context(), store(t)
	var x atomic.Int32
	x.Store(1)
	a := node(t, "a", &x)
	m := open(t, root, a)
	r, err := m.Resolve(ctx, key, req)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, r.ID)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	bad := func(err error) {
		check(err)
		if _, err := m.Lookup(ctx, key, req); err == nil || errors.Is(err, manager.ErrUnbound) {
			t.Fatal("unsafe binding", err)
		}
		check(os.Remove(path))
	}
	check(os.Rename(path, path+".saved"))
	bad(os.Symlink(path+".saved", path))
	bad(os.Symlink(path+".missing", path))
	bad(syscall.Mkfifo(path, 0600))
	data, err := os.ReadFile(path + ".saved")
	check(err)
	bad(os.WriteFile(path, append(data, bytes.Repeat([]byte(" "), 16<<10)...), 0600))
	bad(os.WriteFile(path, append([]byte(`{"extra":0,`), data[1:]...), 0600))
	check(os.WriteFile(path, data, 0600))
	bad(os.Chmod(path, 0640))
	a.ID = strings.Repeat("x", 16<<10)
	if _, err := open(t, root, a).Resolve(ctx, key, req); err == nil {
		t.Fatal("published oversized binding")
	}
	check(os.Rename(path+".saved", path+".retired"))
	if _, err := m.Resolve(ctx, key, req); !errors.Is(err, manager.ErrRetired) {
		t.Fatal(err)
	}
}

func TestBoundedHeartbeat(t *testing.T) {
	var x atomic.Int32
	x.Store(-1)
	a := node(t, "a", &x)
	m, err := manager.New(store(t), []manager.Node{a}, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Heartbeat(t.Context(), a.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestCapacityOnlyAffectsPlacement(t *testing.T) {
	var epoch atomic.Int32
	epoch.Store(1)
	var x, y atomic.Value
	set := func(v *atomic.Value, version string, max, active, queue int) {
		v.Store(fmt.Sprintf(`"releaseVersion":"%s","limits":{"maxSandboxes":%d},"admission":{"activeSandboxes":%d,"queuedCommands":%d},`, version, max, active, queue))
	}
	a, b := loaded(t, "a", &epoch, &x), loaded(t, "b", &epoch, &y)
	need := req
	need.Release = "tested"
	for _, tc := range []struct {
		name           string
		ax, bx, aq, bq int
		version, want  string
	}{
		{"idle", 1, 0, 0, 0, "tested", "b"},
		{"same fraction", 1, 2, 0, 0, "tested", "a"},
		{"shorter queue", 1, 2, 1, 0, "tested", "b"},
		{"less utilization", 1, 1, 0, 0, "tested", "b"},
		{"skip full", 2, 3, 0, 0, "tested", "b"},
		{"version mismatch", 1, 0, 0, 0, "other", "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := open(t, store(t), a, b)
			set(&x, "tested", 2, tc.ax, tc.aq)
			set(&y, tc.version, 4, tc.bx, tc.bq)
			r, err := m.Resolve(t.Context(), key, need)
			if err != nil || r.NodeID != tc.want {
				t.Fatal(r, err)
			}
			set(&x, "tested", 2, 2, 0)
			set(&y, "tested", 4, 4, 0)
			pinned, err := m.Lookup(t.Context(), key, need)
			if err != nil || pinned.NodeID != tc.want {
				t.Fatal("moved a pinned workspace", pinned, err)
			}
			other := manager.Key{Tenant: "other", Workspace: "new"}
			if _, err := m.Resolve(t.Context(), other, need); !errors.Is(err, manager.ErrNoCapacity) {
				t.Fatal(err)
			}
			if _, err := m.Lookup(t.Context(), other, need); !errors.Is(err, manager.ErrUnbound) {
				t.Fatal("unexpected binding", err)
			}
			set(&x, "tested", 2, 0, 0)
			if r, err := m.Resolve(t.Context(), other, need); err != nil || r.NodeID != "a" || !r.Created {
				t.Fatal(r, err)
			}
		})
	}
}

func TestOfflinePlacementChecksBeforeRanking(t *testing.T) {
	const ready = `{"apiVersion":1,"serverId":"00000000-0000-4000-8000-000000000001","releaseVersion":"tested",
        "capabilities":["sessions","files","calls","volumes"],"limits":{"maxSandboxes":4},
        "admission":{"activeSandboxes":0},"files":{"available":true},
        "profiles":{"trusted":{"hostCalls":false,"reduceHostMetadata":true,"network":"none",
        "sessionTtlMillis":1000,"timeoutMillis":500,"outputLimitBytes":1024,"transferBytes":32}}}`
	type responder struct {
		body atomic.Value
		hits atomic.Int32
	}
	serve := func(name string, response *responder) manager.Node {
		socket := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		server := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/v1/info" {
				t.Error(r.Method, r.URL)
			}
			response.hits.Add(1)
			fmt.Fprint(w, response.body.Load().(string))
		})}
		go server.Serve(l)
		t.Cleanup(func() { server.Close() })
		return manager.Node{ID: name, Socket: socket, Profile: "trusted"}
	}
	ctx := t.Context()
	var x, y responder
	a, b := serve("a", &x), serve("b", &y)
	need := req
	need.Release, need.Offline, need.HostCalls = "tested", true, false
	busy := strings.Replace(ready, `"activeSandboxes":0`, `"activeSandboxes":1`, 1)
	for _, tc := range []struct{ name, old, new string }{
		{"files", `"available":true`, `"available":false`},
		{"host calls", `"hostCalls":false`, `"hostCalls":true`},
		{"network", `"none"`, `{"allow":["example.org"]}`},
		{"bounds", `"transferBytes":32`, `"transferBytes":0`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := open(t, store(t), a, b)
			broken := strings.Replace(ready, tc.old, tc.new, 1)
			x.body.Store(broken)
			y.body.Store(busy)
			x.hits.Store(0)
			y.hits.Store(0)
			first, err := m.Resolve(ctx, key, need)
			if err != nil || !first.Created || first.NodeID != "b" || x.hits.Load() != 1 || y.hits.Load() != 1 {
				t.Fatal("expected one probe per candidate", first, err, x.hits.Load(), y.hits.Load())
			}
			y.body.Store(broken)
			other := manager.Key{Tenant: "next", Workspace: "another"}
			if _, err := m.Resolve(ctx, other, need); err == nil {
				t.Fatal("placed on incompatible node")
			}
			if _, err := m.Lookup(ctx, other, need); !errors.Is(err, manager.ErrUnbound) {
				t.Fatal(err)
			}
			x.body.Store(ready)
			if _, err := m.Resolve(ctx, key, need); err == nil {
				t.Fatal("accepted drift or moved the binding")
			}
			y.body.Store(busy)
			again, err := m.Lookup(ctx, key, need)
			if err != nil || again.Binding != first.Binding {
				t.Fatal(again, err)
			}
		})
	}
}
