package sb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"reflect"
	"strings"
)

const maxPayload = 65536

// File identifies a workspace-relative input. Only host handlers receive captured Bytes.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  []byte `json:"-"`
}

// ReadFile must authorize the path and return bounded bytes from the calling workspace.
// The SDK never opens a guest-selected path on the host.
type ReadFile func(context.Context, string) ([]byte, error)

// Dispatch checks one untrusted host call. The caller owns deduplication and
// authorization. A handler error or oversized reply may follow a committed effect.
func (r *Registry) Dispatch(ctx context.Context, request []byte, read ReadFile) ([]byte, error) {
	if len(request) > maxPayload {
		return nil, errors.New("request exceeds 64 KiB")
	}
	var call struct {
		Command string         `json:"command"`
		Args    jsontext.Value `json:"args"`
	}
	if err := json.Unmarshal(request, &call, json.RejectUnknownMembers(true)); err != nil {
		return nil, err
	}
	b, ok := r.commands[call.Command]
	if !ok || !b.tool.Host {
		return nil, errors.New("unknown host command")
	}
	result, err := b.run(ctx, call.Args, read)
	if err != nil {
		return nil, err
	}
	if len(result) > maxPayload {
		return nil, errors.New("reply exceeds 64 KiB")
	}
	return result, nil
}

// Serve runs one guest command with argv excluding the executable name.
func (r *Registry) Serve(ctx context.Context, argv []string, in io.Reader, out io.Writer) error {
	if len(argv) != 1 {
		return errors.New("expected one command name")
	}
	b, ok := r.commands[argv[0]]
	if !ok || b.tool.Host {
		return errors.New("unknown guest command")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxPayload+1))
	if err != nil {
		return err
	}
	if len(raw) > maxPayload {
		return errors.New("arguments exceed 64 KiB")
	}
	reply, err := b.run(ctx, raw, nil)
	if err != nil {
		return err
	}
	_, err = out.Write(reply)
	return err
}

func (b binding) run(ctx context.Context, raw jsontext.Value, read ReadFile) ([]byte, error) {
	if raw.Kind() != '{' {
		return nil, errors.New("expected argument object")
	}
	var args map[string]jsontext.Value
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	for name := range args {
		if _, ok := b.fields[name]; !ok {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
	}
	v := reflect.New(b.tool.typ).Elem()
	var files []*File
	for _, a := range b.tool.Args {
		field := v.Field(b.fields[a.Name])
		value, ok := args[a.Name]
		if !ok {
			if a.Required || (a.Kind == "file" && b.defaults[a.Name] != nil) {
				return nil, fmt.Errorf("missing %q", a.Name)
			}
			if value = b.defaults[a.Name]; value == nil {
				if a.Multiple {
					field.Set(reflect.MakeSlice(field.Type(), 0, 0))
				}
				continue
			}
		}
		if err := decode(value, a, field); err != nil {
			return nil, fmt.Errorf("argument %q: %w", a.Name, err)
		}
		if a.Kind == "file" {
			if a.Multiple {
				for i := 0; i < field.Len(); i++ {
					files = append(files, field.Index(i).Addr().Interface().(*File))
				}
			} else {
				files = append(files, field.Addr().Interface().(*File))
			}
		}
	}
	for _, f := range files {
		if !fs.ValidPath(f.Path) || f.Path == "." || strings.ContainsAny(f.Path, "\\\x00") || len(f.SHA256) != 64 {
			return nil, errors.New("invalid file reference")
		}
		if _, err := hex.DecodeString(f.SHA256); err != nil || strings.ToLower(f.SHA256) != f.SHA256 {
			return nil, errors.New("invalid file digest")
		}
	}
	if b.tool.Host {
		if err := capture(ctx, files, read); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.tool.invoke(ctx, v)
}

func decode(raw jsontext.Value, a Arg, field reflect.Value) error {
	if raw.Kind() == 'n' {
		return errors.New("null argument")
	}
	if a.Multiple {
		var values []jsontext.Value
		if err := json.Unmarshal(raw, &values); err != nil {
			return err
		}
		if a.Required && len(values) == 0 {
			return errors.New("empty required array")
		}
		for _, v := range values {
			if v.Kind() == 'n' {
				return errors.New("null array element")
			}
		}
	}
	return json.Unmarshal(raw, field.Addr().Interface(), json.RejectUnknownMembers(true))
}

func capture(ctx context.Context, files []*File, read ReadFile) error {
	remaining := 64 << 20
	for _, f := range files {
		if read == nil {
			return errors.New("missing trusted file reader")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		data, err := read(ctx, f.Path)
		if err != nil {
			return err
		}
		if len(data) > remaining {
			return errors.New("file inputs exceed 64 MiB")
		}
		remaining -= len(data)
		f.Bytes = bytes.Clone(data)
		sum := sha256.Sum256(f.Bytes)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			return errors.New("file digest mismatch")
		}
	}
	return nil
}
