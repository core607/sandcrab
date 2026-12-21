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
		fmt.Fprintf(w, `{"apiVersion":1,"serverId":"00000000-0000-4000-8000-%012d",
			"profiles":{"trusted":{"hostCalls":true,"reduceHostMetadata":%t}},"capabilities":["volumes"]}`, n, n != 0)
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
