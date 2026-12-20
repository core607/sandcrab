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
