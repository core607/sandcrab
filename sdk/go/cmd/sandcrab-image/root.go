package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Inspect the archive without ever unpacking image-selected paths on the operator host.
// Native import remains authoritative for normalized identity, archive policy and limits.
func validate(ctx context.Context, in io.Reader) error {
	tr := tar.NewReader(in)
	nodes := map[string]byte{}
	links := map[string]string{}
	executable := map[string]bool{}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
		if (h.Name == "." || h.Name == "./") && h.Typeflag == tar.TypeDir {
			continue
		}
		if !fs.ValidPath(name) || name == "." || nodes[name] != 0 || len(name) > 4096 ||
			strings.Count(name, "/") >= 64 || strings.Contains(name, "\\") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return fmt.Errorf("invalid or duplicate path %q", name)
		}
		for part := range strings.SplitSeq(name, "/") {
			if len(part) > 255 {
				return errors.New("oversized path component")
			}
		}
		if len(nodes) >= 100000 {
			return errors.New("more than 100000 archive entries")
		}
		nodes[name] = h.Typeflag
		for key := range h.PAXRecords {
			if strings.HasPrefix(key, "GNU.sparse.") || key == "SCHILY.realsize" {
				return errors.New("sparse files unsupported")
			}
		}
		switch h.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg:
			executable[name] = h.Mode&0100 != 0 && h.Size > 0
		case tar.TypeLink:
			target := strings.TrimPrefix(h.Linkname, "./")
			if _, ok := executable[target]; !ok {
				return fmt.Errorf("invalid hard link %q", name)
			}
			executable[name] = executable[target]
		case tar.TypeSymlink:
			if h.Linkname == "" || len(h.Linkname) > 4096 || !utf8.ValidString(h.Linkname) {
				return fmt.Errorf("invalid link %q", name)
			}
			links[name] = h.Linkname
		default:
			return fmt.Errorf("unsupported archive entry %q", name)
		}
	}
	for name := range nodes {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if kind := nodes[parent]; kind != 0 && kind != tar.TypeDir {
				return fmt.Errorf("non-directory ancestor of %q", name)
			}
		}
	}
	var block [32768]byte
	for {
		n, err := in.Read(block[:])
		if len(bytes.Trim(block[:n], "\x00")) != 0 {
			return errors.New("trailing archive data")
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	name := "bin/bash"
	for range 40 {
		if executable[name] {
			return nil
		}
		if len(name) > 4096 || strings.Count(name, "/") >= 64 {
			break
		}
		parts := strings.Split(name, "/")
		resolved := false
		for i := range parts {
			prefix := strings.Join(parts[:i+1], "/")
			target, ok := links[prefix]
			if !ok {
				continue
			}
			if !path.IsAbs(target) {
				target = path.Join("/", path.Dir(prefix), target)
			}
			name = strings.TrimPrefix(path.Join(target, strings.Join(parts[i+1:], "/")), "/")
			resolved = true
			break
		}
		if !resolved {
			break
		}
	}
	return errors.New("root needs executable /bin/bash")
}
