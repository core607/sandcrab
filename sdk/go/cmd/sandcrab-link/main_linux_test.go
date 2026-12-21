package main

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"testing/synctest"
	"time"

	sc "github.com/core607/sandcrab/sdk/go"
)

// Run as root in a disposable Linux environment to match the native peer check.
func TestPair(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root daemon fixture")
	}
	dir, err := os.MkdirTemp("/run", "link-")
	check(t, err)
	defer os.RemoveAll(dir)
	for _, role := range []string{"node", "client"} {
		cert, key := identity(t, role)
		check(t, os.WriteFile(dir+"/"+role+".pem", cert, 0600))
		check(t, os.WriteFile(dir+"/"+role+".key", key, 0600))
	}
	daemon, err := net.ListenUnix("unix", &net.UnixAddr{Name: dir + "/api", Net: "unix"})
	check(t, err)
	defer daemon.Close()
	check(t, os.Chmod(dir+"/api", 0660))
	deadline := time.Now().Add(8 * time.Second)
	check(t, daemon.SetDeadline(deadline))
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	address := probe.Addr().String()
	check(t, probe.Close())
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	check(t, os.Mkdir(dir+"/private", 0700))
	check(t, os.Symlink(dir, dir+"/alias"))
	stopped, abort := context.WithCancel(ctx)
	abort()
	err = run(stopped, []string{"client", "-address", address, "-socket", dir + "/alias/private/api",
		"-cert", dir + "/client.pem", "-key", dir + "/client.key", "-peer", dir + "/node.pem"})
	if err == nil || err.Error() != "unsafe directory "+dir+"/alias" {
		t.Fatalf("expected symlink ancestor refusal, got %v", err)
	}
	start := func(role, other, socket, network, endpoint string) context.CancelFunc {
		live, stop := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() {
			done <- run(live, []string{role, "-address", address, "-socket", dir + socket,
				"-cert", dir + "/" + role + ".pem", "-key", dir + "/" + role + ".key", "-peer", dir + "/" + other + ".pem"})
		}()
		for {
			select {
			case err := <-done:
				stop()
				t.Fatalf("%s stopped early: %v", role, err)
			default:
			}
			if network == "unix" {
				if fi, err := os.Stat(endpoint); err == nil && fi.Mode().Perm() == 0600 {
					break
				}
			} else if c, err := net.Dial(network, endpoint); err == nil {
				c.Close()
				break
			}
			time.Sleep(time.Millisecond)
		}
		return func() { stop(); check(t, <-done) }
	}
	stopNode := start("node", "client", "/api", "tcp", address)
	defer stopNode()
	path := dir + "/caller"
	stopClient := start("client", "node", "/caller", "unix", path)

	request, err := net.Dial("unix", path)
	check(t, err)
	defer request.Close()
	check(t, request.SetDeadline(deadline))
	const input = "GET /v1/info HTTP/1.1\r\nHost: sandcrab\r\nConnection: close\r\n\r\n"
	_, err = io.WriteString(request, input)
	check(t, err)
	check(t, request.(*net.UnixConn).CloseWrite())
	native, err := daemon.Accept()
	check(t, err)
	defer native.Close()
	check(t, native.SetDeadline(deadline))
	body, err := io.ReadAll(native)
	check(t, err)
	if string(body) != input {
		t.Fatal("changed request")
	}
	response := "HTTP/1.1 307 Temporary Redirect\r\nLocation: /other\r\nContent-Length: 4\r\n\r\nbody"
	_, err = io.WriteString(native, response)
	check(t, err)
	got := make([]byte, len(response))
	_, err = io.ReadFull(request, got)
	check(t, err)
	if string(got) != response {
		t.Fatal("changed response before EOF")
	}

	client, err := sc.NewClient(path)
	check(t, err)
	mutation := make(chan error, 1)
	go func() {
		const id = "b5194ea8-13ff-418d-a177-6ebdce9cc362"
		_, err := client.SubmitRun(ctx, sc.RunRequest{Ref: sc.Ref{ID: id, ServerID: id}})
		mutation <- err
	}()
	pending, err := daemon.Accept()
	check(t, err)
	defer pending.Close()
	check(t, pending.SetDeadline(deadline))
	r, err := http.ReadRequest(bufio.NewReader(pending))
	check(t, err)
	check(t, r.Body.Close())
	stopClient()
	if _, ok := errors.AsType[*sc.UncertainError](<-mutation); !ok {
		t.Fatal("lost mutation did not have uncertain outcome")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("socket survived shutdown")
	}
}

type pipeDestination struct{ net.Conn }

func (p pipeDestination) CloseWrite() error { return p.Close() }

func TestRelayDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caller, from := net.Pipe()
		to, node := net.Pipe()
		defer caller.Close()
		defer node.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
		defer cancel()
		done := make(chan struct{})
		go func() {
			defer close(done)
			relay(ctx, from, pipeDestination{to})
		}()
		// Advance while forwarding slowly, then leave both copies blocked.
		for range 5 {
			time.Sleep(time.Minute)
			_, err := caller.Write([]byte{1})
			check(t, err)
			_, err = io.ReadFull(node, make([]byte, 1))
			check(t, err)
		}
		_, err := caller.Write([]byte{2})
		check(t, err)
		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-done:
		default:
			t.Fatal("relay still blocked after deadline")
		}
		for _, c := range []net.Conn{caller, node} {
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("expected closed peer, got %v", err)
			}
		}
	})
}

func TestConnectionLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	check(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	result := make(chan error, 1)
	go func() {
		result <- serve(ctx, listener, func(_ context.Context, c net.Conn) {
			io.Copy(c, c)
		})
	}()
	defer func() { cancel(); check(t, <-result) }()
	var admitted []net.Conn
	for range maxLinks + 1 {
		c, err := net.Dial("tcp", listener.Addr().String())
		check(t, err)
		defer c.Close()
		check(t, c.SetDeadline(time.Now().Add(2*time.Second)))
		if len(admitted) == maxLinks {
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("overflow connection was not closed: %v", err)
			}
			break
		}
		admitted = append(admitted, c)
	}
	for _, c := range admitted {
		_, err := c.Write([]byte{42})
		check(t, err)
		var reply [1]byte
		_, err = io.ReadFull(c, reply[:])
		check(t, err)
		if reply[0] != 42 {
			t.Fatal("admitted connection disrupted")
		}
	}
}
