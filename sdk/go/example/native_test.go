package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	sc "github.com/core607/sandcrab/sdk/go"
	"github.com/core607/sandcrab/sdk/go/sb"
)

// TestNative runs against one fresh disposable service.
func TestNative(t *testing.T) {
	path := os.Getenv("SANDCRAB_GO_TEST_SOCKET")
	if path == "" {
		t.Skip("requires the disposable conformance service")
	}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	c, err := sc.NewClient(path)
	check(err)
	info, err := c.Info(ctx)
	check(err)
	if !info.Profiles["python"].HostCalls {
		t.Fatal("missing host calls")
	}
	finite, err := c.SubmitRun(ctx, sc.RunRequest{
		Ref: sc.Ref{ID: "b5194ea8-13ff-418d-a177-6ebdce9cc362", ServerID: info.ServerID}, Profile: "python",
		Command: []string{"python3", "-c", "print(42)"},
	})
	check(err)
	finite, err = c.WaitRun(ctx, finite.Ref)
	check(err)
	if finite.State != "succeeded" || finite.Result == nil || finite.Result.Stdout != "42\n" {
		t.Fatalf("finite result %+v", finite.Result)
	}
	check(c.ForgetRun(ctx, finite.Ref))
	tree := os.Getenv("SANDCRAB_GO_TEST_TREE")
	precondition := ""
	if tree != "" {
		f, err := os.Open(os.Getenv("SANDCRAB_GO_TEST_TAR"))
		check(err)
		defer f.Close()
		stat, err := f.Stat()
		check(err)
		wrong := strings.Repeat("0", 64)
		err = c.EnsureTemplate(ctx, "python", wrong, f, stat.Size())
		if api, ok := errors.AsType[*sc.APIError](err); !ok || api.Status != 409 || api.Code != "TEMPLATE_ID_MISMATCH" {
			t.Fatalf("wrong tree accepted or unexpected rejection: %v", err)
		}
		check(c.EnsureTemplate(ctx, "python", tree, f, stat.Size()))
		check(c.EnsureTemplate(ctx, "python", tree, strings.NewReader(""), stat.Size()))
		precondition = "test \"$(cat hello.txt)\" = check && "
	}
	session, err := c.OpenSession(ctx, sc.SessionRequest{
		TemplateID: tree,
		Ref:        sc.Ref{ID: "ab0bd2b1-7c65-4e51-99c6-60982d019930", ServerID: info.ServerID}, Profile: "python",
	})
	check(err)
	run, err := c.Exec(ctx, session.Ref, sc.Command{
		ID:      "1b10c6b0-c025-4c94-8f93-6784a18b58d8",
		Command: precondition + `printf '%s' '{"command":"answer","args":{}}' | sandcrab call -`,
		Limits:  sc.Limits{KeepResult: true},
	})
	check(err)
	count := 0
	tools, err := sb.New(sb.Host(sb.Command{Name: "answer"}, func(context.Context, struct{}) ([]byte, error) {
		count++
		return []byte("42"), nil
	}))
	check(err)
	d, err := sc.NewDispatcher(c, run.Ref, func(ctx context.Context, call sc.Call) ([]byte, error) {
		return tools.Dispatch(ctx, call.Payload, nil)
	})
	check(err)
	_, err = d.Drive(ctx)
	check(err)
	run, err = c.WaitRun(ctx, run.Ref)
	check(err)
	if count != 1 || run.State != "succeeded" || run.Result == nil || run.Result.Stdout != "42" {
		t.Fatalf("calls %d, result %+v", count, run.Result)
	}
	check(c.ForgetRun(ctx, run.Ref))
	session, err = c.CloseSession(ctx, session.Ref)
	check(err)
	for session.State != "closed" {
		time.Sleep(25 * time.Millisecond)
		session, err = c.GetSession(ctx, session.Ref)
		check(err)
	}
	check(c.ForgetSession(ctx, session.Ref))
}
