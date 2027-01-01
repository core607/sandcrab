package sb_test

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/core607/sandcrab/sdk/go/sb"
)

func TestSharedContract(t *testing.T) {
	raw, err := os.ReadFile("../../../crates/sandcrab/tests/sb.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Manifest  any          `json:"manifest"`
		BadGroups [][]sb.Group `json:"badGroups"`
		Guest     [][2]string  `json:"guest"`
		BadArgs   []string     `json:"badArgs"`
		Request   string       `json:"request"`
		BadCalls  []string     `json:"badCalls"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	type filter struct {
		Limit int64    `json:"limit" default:"10"`
		All   bool     `json:"all"`
		Tags  []string `json:"tags"`
	}
	type save struct {
		Input sb.File `json:"input" sb:"required,positional"`
	}
	const command = "media games list"
	tools := []sb.Tool{
		sb.Guest(sb.Command{Name: command}, "/tools", func(ctx context.Context, v filter) ([]byte, error) {
			return fmt.Appendf(nil, "%d %t %d", v.Limit, v.All, len(v.Tags)), nil
		}),
		sb.Host(sb.Command{Name: "media save"}, func(ctx context.Context, v save) ([]byte, error) {
			return v.Input.Bytes, nil
		}),
	}
	groups := []sb.Group{{Name: "media", Description: "Manage media"}, {Name: "media games", Description: "Browse games"}}
	r, err := sb.NewWithGroups(groups, tools...)
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := json.Unmarshal(r.Manifest(), &got); err != nil || !reflect.DeepEqual(got, cases.Manifest) {
		t.Fatal(string(r.Manifest()))
	}
	for _, invalid := range cases.BadGroups {
		if _, err := sb.NewWithGroups(invalid, tools...); err == nil {
			t.Fatal(invalid)
		}
	}
	for _, pair := range cases.Guest {
		var out bytes.Buffer
		if err := r.Serve(t.Context(), []string{command}, strings.NewReader(pair[0]), &out); err != nil || out.String() != pair[1] {
			t.Fatal(pair, err)
		}
	}
	for _, v := range cases.BadArgs {
		if err := r.Serve(t.Context(), []string{command}, strings.NewReader(v), &bytes.Buffer{}); err == nil {
			t.Fatal(v)
		}
	}
	read := func(context.Context, string) ([]byte, error) { return []byte("abc"), nil }
	for _, v := range cases.BadCalls {
		if _, err := r.Dispatch(t.Context(), []byte(v), read); err == nil {
			t.Fatal(v)
		}
	}
	if out, err := r.Dispatch(t.Context(), []byte(cases.Request), read); err != nil || string(out) != "abc" {
		t.Fatal(string(out), err)
	}
}

func TestInferredSchema(t *testing.T) {
	type input struct {
		Files  []sb.File `json:"files" sb:"required,positional" description:"Workspace inputs"`
		Values []int64   `json:"values" default:"[1,2]"`
	}
	tool := sb.Guest(sb.Command{Name: "inspect"}, "/tools", func(context.Context, input) ([]byte, error) { return nil, nil })
	r, err := sb.New(tool)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(r.Manifest()); !strings.Contains(got, `"kind":"file","description":"Workspace inputs","positional":true,"multiple":true,"required":true`) || !strings.Contains(got, `"default":[1,2]`) {
		t.Fatal(got)
	}
	type badFlag struct {
		X string `json:"x" sb:"require"`
	}
	type badDefault struct {
		X int `json:"x" default:"true"`
	}
	type badKind struct {
		X *int `json:"x"`
	}
	for _, invalid := range []sb.Tool{
		sb.Host(sb.Command{Name: "x"}, func(context.Context, badFlag) ([]byte, error) { return nil, nil }),
		sb.Host(sb.Command{Name: "x"}, func(context.Context, badDefault) ([]byte, error) { return nil, nil }),
		sb.Host(sb.Command{Name: "x"}, func(context.Context, badKind) ([]byte, error) { return nil, nil }),
	} {
		if _, err := sb.New(invalid); err == nil {
			t.Fatal("invalid inferred field")
		}
	}
}
