package sb_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/core607/sandcrab/sdk/go/sb"
)

type query struct {
	Limit  int64    `json:"max_items"`
	Last   bool     `json:"last"`
	Labels []string `json:"labels"`
}

func games() sb.Command {
	return sb.Command{Name: "games list", Args: []sb.Arg{
		{Name: "max_items", Kind: "int", Default: 10},
		{Name: "last", Kind: "bool"},
		{Name: "labels", Kind: "str", Multiple: true},
	}}
}

func echo(ctx context.Context, q query) ([]byte, error) {
	return fmt.Appendf(nil, "%d %t %v", q.Limit, q.Last, q.Labels), nil
}

func TestManifest(t *testing.T) {
	c := games()
	tools, err := sb.New(sb.Guest(c, "/tools", echo), sb.Host(sb.Command{Name: "save"}, func(context.Context, struct{}) ([]byte, error) { return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	c.Args[0].Name = "changed"
	tools.Manifest()[0] = '?'
	const want = `{"version":1,"commands":[{"name":"games list","args":[{"name":"max_items","kind":"int","default":10},{"name":"last","kind":"bool"},{"name":"labels","kind":"str","multiple":true}],"exec":["/tools","games list"]},{"name":"save","args":[],"host":true}]}`
	if got := string(tools.Manifest()); got != want {
		t.Fatal(got)
	}
	for body, want := range map[string]string{`{}`: "10 false []", `{"max_items":5,"last":true,"labels":["a","b"]}`: "5 true [a b]"} {
		var out bytes.Buffer
		if err := tools.Serve(t.Context(), []string{"games list"}, strings.NewReader(body), &out); err != nil || out.String() != want {
			t.Fatal(out.String(), err)
		}
	}
	if err := tools.Serve(t.Context(), []string{"save"}, strings.NewReader("{}"), &bytes.Buffer{}); err == nil {
		t.Fatal("host handler exposed to guest")
	}
	if _, err := tools.Dispatch(t.Context(), []byte(`{"command":"games list","args":{}}`), nil); err == nil {
		t.Fatal("guest handler exposed on host")
	}
}

func TestRejectInvalidRegistration(t *testing.T) {
	for _, mutate := range []func(*sb.Command){
		func(c *sb.Command) { c.Name = "bad  name" },
		func(c *sb.Command) { c.Args[2].Name = "last" },
		func(c *sb.Command) { c.Args[0].Kind = "str" },
		func(c *sb.Command) { c.Args[0].Required = true },
		func(c *sb.Command) { c.Args[0].Default = "3" },
		func(c *sb.Command) { c.Args[0].Name = "max-items" },
		func(c *sb.Command) {
			c.Args[0], c.Args[2] = c.Args[2], c.Args[0]
			c.Args[0].Positional = true
			c.Args[2].Positional = true
		},
	} {
		c := games()
		mutate(&c)
		if _, err := sb.New(sb.Host(c, echo)); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	tool := sb.Host(games(), echo)
	if _, err := sb.New(tool, tool); err == nil {
		t.Fatal("duplicate")
	}
}

func TestStrictHost(t *testing.T) {
	called := 0
	tools, err := sb.New(sb.Host(games(), func(context.Context, query) ([]byte, error) { called++; return nil, errors.New("unknown effect") }))
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		`{}`, `{"command":"games list"}`, `{"command":"games list","args":null}`,
		`{"command":"games list","args":{},"user":"x"}`, `{"command":"games list","args":{},"args":{}}`,
		`{"command":"games list","args":{"max_items":1.2}}`, `{"command":"games list","args":{"last":1}}`,
		`{"command":"games list","args":{"last":null}}`, `{"command":"games list","args":{"Last":true}}`,
		`{"command":"games list","args":{"labels":[null]}}`, `{"command":"games list","args":{}}{}`,
		`{"command":"games list","args":{}}` + strings.Repeat(" ", 65536),
	} {
		if _, err := tools.Dispatch(t.Context(), []byte(body), nil); err == nil {
			t.Fatal(body)
		}
	}
	if called != 0 {
		t.Fatal("bad input reached handler")
	}
	if _, err := tools.Dispatch(t.Context(), []byte(`{"command":"games list","args":{}}`), nil); err == nil || called != 1 {
		t.Fatal("handler error lost or retried")
	}
}

func TestFileCapture(t *testing.T) {
	type save struct {
		Files []sb.File `json:"files"`
	}
	data := []byte("before")
	called := 0
	tools, err := sb.New(sb.Host(sb.Command{Name: "save", Args: []sb.Arg{{Name: "files", Kind: "file", Required: true, Multiple: true}}}, func(ctx context.Context, s save) ([]byte, error) {
		called++
		copy(data, "after!")
		return s.Files[0].Bytes, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	read := func(context.Context, string) ([]byte, error) { return data, nil }
	req := fmt.Sprintf(`{"command":"save","args":{"files":[{"path":"a/b","sha256":"%x"}]}}`, sha256.Sum256(data))
	for _, path := range []string{"", "/etc", "../a", "a/./b", "a//b", `a\\b`, `a","bytes":"YQ==`} {
		if _, err := tools.Dispatch(t.Context(), []byte(strings.Replace(req, "a/b", path, 1)), read); err == nil {
			t.Fatal(path)
		}
	}
	for _, raw := range []string{`{"command":"save","args":{"files":[]}}`, `{"command":"save","args":{}}`, req} {
		if _, err := tools.Dispatch(t.Context(), []byte(raw), nil); err == nil {
			t.Fatal(raw)
		}
	}
	data[0] = 'x'
	if _, err := tools.Dispatch(t.Context(), []byte(req), read); err == nil || called != 0 {
		t.Fatal("unverified bytes accepted")
	}
	data[0] = 'b'
	result, err := tools.Dispatch(t.Context(), []byte(req), read)
	if err != nil || string(result) != "before" || called != 1 {
		t.Fatalf("%s %v", result, err)
	}
}
