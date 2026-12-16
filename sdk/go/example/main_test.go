package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/core607/sandcrab/sdk/go/sb"
)

func TestHost(t *testing.T) {
	type Save struct {
		Files []sb.File `json:"files"`
	}
	save := sb.Command{Name: "save", Args: []sb.Arg{
		{Name: "files", Kind: "file", Required: true, Positional: true, Multiple: true},
	}}
	tools, err := sb.New(sb.Host(save, func(ctx context.Context, s Save) ([]byte, error) {
		return s.Files[0].Bytes, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, path string) ([]byte, error) {
		if path != "result.txt" {
			return nil, errors.New("denied")
		}
		return []byte("sample"), nil
	}
	request := fmt.Sprintf(`{"command":"save","args":{"files":[{"path":"result.txt","sha256":"%x"}]}}`, sha256.Sum256([]byte("sample")))
	got, err := tools.Dispatch(t.Context(), []byte(request), read)
	if err != nil || string(got) != "sample" {
		t.Fatalf("%q, %v", got, err)
	}
}
