package main

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func rootTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	out := tar.NewWriter(&buf)
	for _, h := range entries {
		if err := out.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := out.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestMergedRoot(t *testing.T) {
	shell := tar.Header{Name: "usr/bin/bash", Typeflag: tar.TypeReg, Mode: 0755, Size: 1}
	bin := tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "usr/bin"}
	valid := rootTar(t, shell, bin)
	if err := validate(t.Context(), bytes.NewReader(valid)); err != nil {
		t.Fatal(err)
	}
	for i, data := range [][]byte{
		rootTar(t, shell),
		rootTar(t, shell, bin, shell),
		rootTar(t, shell, bin, tar.Header{Name: "bin/x", Typeflag: tar.TypeReg}),
		rootTar(t, shell, bin, tar.Header{Name: "../unexpected", Typeflag: tar.TypeReg}),
		rootTar(t, shell, bin, tar.Header{Name: "device", Typeflag: tar.TypeChar}),
		rootTar(t, shell, bin, tar.Header{Name: "file", Typeflag: tar.TypeLink, Linkname: "missing"}),
		rootTar(t, shell, tar.Header{Name: "bin", Typeflag: tar.TypeSymlink, Linkname: "bin"}),
		rootTar(t, tar.Header{Name: "bin/bash", Typeflag: tar.TypeReg, Size: 1, Mode: 0644}),
		append(valid, byte(1)),
		valid[:512],
	} {
		if err := validate(t.Context(), bytes.NewReader(data)); err == nil {
			t.Errorf("accepted invalid archive %d", i)
		}
	}
}

func TestInputValidation(t *testing.T) {
	hash := strings.Repeat("a", 64)
	for _, args := range [][]string{
		{"--output", "a.tar", "--socket", "sock", "docker", "image"},
		{"--endpoint", "http://127.0.0.1:9011", "--socket", "sock", "tools", "."},
		{"--platform", "windows/amd64", "docker", "image"},
		{"--timeout", "0s", "docker", "image"},
		{"--expected-id", "bad", "build", "."},
		{"pull", "latest"}, {"docker", "--help"}, {"build", "https://example.invalid/repo"},
		{"compose", hash, hash}, {"compose", hash}, {"compose", "bad", hash},
		{"root", t.TempDir()},
	} {
		if err := run(t.Context(), args); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
}

func TestOutputBound(t *testing.T) {
	var buf bytes.Buffer
	sink := &bounded{&buf, 2}
	if _, err := sink.Write([]byte("ok")); err != nil {
		t.Fatal(err)
	}
	if _, err := sink.Write([]byte("!")); err == nil || buf.String() != "ok" {
		t.Fatal("overran byte limit")
	}
}
