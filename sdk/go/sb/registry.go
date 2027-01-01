// Package sb binds version 1 sandbox commands to typed Go functions.
package sb

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Group describes a strict prefix of at least one registered command.
type Group struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Command names may contain space-separated subcommands.
type Command struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Args        []Arg  `json:"args"`
}

// Arg uses the JSON key as its name. A flag like --max-items binds max_items.
type Arg struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"` // str, int, bool or file
	Description string `json:"description,omitempty"`
	Positional  bool   `json:"positional,omitzero"`
	Multiple    bool   `json:"multiple,omitzero"`
	Required    bool   `json:"required,omitzero"`
	Default     any    `json:"default,omitzero"`
}

// Tool is a registration for New.
type Tool struct {
	Command
	Exec   []string `json:"exec,omitempty"`
	Host   bool     `json:"host,omitzero"`
	typ    reflect.Type
	invoke func(context.Context, reflect.Value) ([]byte, error)
}

// Host registers a caller-side handler. T is a struct with a tagged field per argument.
func Host[T any](c Command, handler func(context.Context, T) ([]byte, error)) Tool {
	t := register(c, handler)
	t.Host = true
	return t
}

// Guest registers a handler served by the executable at the given guest path.
func Guest[T any](c Command, executable string, handler func(context.Context, T) ([]byte, error)) Tool {
	t := register(c, handler)
	t.Exec = []string{executable, c.Name}
	return t
}

func register[T any](c Command, handler func(context.Context, T) ([]byte, error)) Tool {
	t := Tool{Command: c, typ: reflect.TypeFor[T]()}
	if handler != nil {
		t.invoke = func(ctx context.Context, v reflect.Value) ([]byte, error) { return handler(ctx, v.Interface().(T)) }
	}
	return t
}

// Registry is immutable. Handlers may be invoked concurrently.
type Registry struct {
	commands map[string]binding
	manifest []byte
}

type binding struct {
	tool     Tool
	fields   map[string]int
	defaults map[string]jsontext.Value
}

// New checks registrations and freezes their manifest.
func New(tools ...Tool) (*Registry, error) {
	return NewWithGroups(nil, tools...)
}

// NewWithGroups adds help for selected command prefixes. Omit groups for older launchers.
func NewWithGroups(groups []Group, tools ...Tool) (*Registry, error) {
	if len(tools) > 256 {
		return nil, errors.New("too many commands")
	}
	r := &Registry{commands: make(map[string]binding)}
	tools = slices.Clone(tools)
	for i, t := range tools {
		t.Args = slices.Clone(t.Args)
		b, err := bind(t)
		if err != nil {
			return nil, fmt.Errorf("command %q: %w", t.Name, err)
		}
		if _, exists := r.commands[t.Name]; exists {
			return nil, fmt.Errorf("duplicate command %q", t.Name)
		}
		r.commands[t.Name] = b
		tools[i] = b.tool
	}
	prefixes := make(map[string]bool)
	for name := range r.commands {
		for i, c := range name {
			if c == ' ' {
				prefixes[name[:i]] = true
				if _, exists := r.commands[name[:i]]; exists {
					return nil, fmt.Errorf("command %q is also a group", name[:i])
				}
			}
		}
	}
	for _, group := range groups {
		if !prefixes[group.Name] || strings.TrimSpace(group.Description) == "" {
			return nil, fmt.Errorf("invalid or duplicate group %q", group.Name)
		}
		delete(prefixes, group.Name)
	}
	data, err := json.Marshal(struct {
		Version  int     `json:"version"`
		Commands []Tool  `json:"commands"`
		Groups   []Group `json:"groups,omitempty"`
	}{1, tools, groups})
	if err != nil {
		return nil, err
	}
	if len(data) > 256<<10 {
		return nil, errors.New("manifest exceeds 256 KiB")
	}
	r.manifest = data
	return r, nil
}

// Manifest returns a fresh copy of the versioned JSON document.
func (r *Registry) Manifest() []byte { return bytes.Clone(r.manifest) }

var word = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,63}$`)

func bind(t Tool) (binding, error) {
	b := binding{t, make(map[string]int), make(map[string]jsontext.Value)}
	words := strings.Split(t.Name, " ")
	if len(words) > 8 || len(t.Args) > 64 || t.invoke == nil || t.typ.Kind() != reflect.Struct || t.typ.NumField() > 64 || t.Host != (len(t.Exec) == 0) {
		return b, errors.New("expected up to eight words, 64 arguments and a struct handler")
	}
	for _, w := range words {
		if !word.MatchString(w) {
			return b, errors.New("invalid command word")
		}
	}
	if !t.Host && (len(t.Exec) != 2 || t.Exec[0] == "" || strings.ContainsRune(t.Exec[0], 0) || t.Exec[1] != t.Name) {
		return b, errors.New("invalid executable")
	}
	for i := 0; i < t.typ.NumField(); i++ {
		f := t.typ.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || name == "" {
			return b, errors.New("handler fields need exported names and json tags")
		}
		if _, dup := b.fields[name]; dup {
			return b, fmt.Errorf("duplicate field %q", name)
		}
		b.fields[name] = i
		if t.Args == nil {
			a, err := inferArg(name, f)
			if err != nil {
				return b, fmt.Errorf("field %s: %w", f.Name, err)
			}
			b.tool.Args = append(b.tool.Args, a)
		}
	}
	t.Args = b.tool.Args
	if len(b.fields) != len(t.Args) {
		return b, errors.New("argument and field counts differ")
	}
	seen := map[string]bool{"help": true}
	optional, variadic := false, false
	for _, a := range t.Args {
		i, ok := b.fields[a.Name]
		if !ok || !word.MatchString(a.Name) || strings.Contains(a.Name, "-") || seen[a.Name] || a.Kind == "" || a.Kind != fieldKind(t.typ.Field(i).Type, a.Multiple) {
			return b, fmt.Errorf("invalid or mismatched argument %q", a.Name)
		}
		seen[a.Name] = true
		if a.Positional {
			if variadic || (optional && a.Required) {
				return b, errors.New("invalid positional order")
			}
			optional, variadic = !a.Required, a.Multiple
		}
		if a.Kind == "bool" {
			neg := "no_" + a.Name
			if seen[neg] {
				return b, fmt.Errorf("conflicting flag %q", neg)
			}
			seen[neg] = true
		}
		if a.Default != nil {
			raw, err := json.Marshal(a.Default)
			typ := t.typ.Field(i).Type
			if a.Kind == "file" {
				typ = reflect.TypeFor[string]()
				if a.Multiple {
					typ = reflect.SliceOf(typ)
				}
			}
			if err != nil || a.Required || decode(raw, a, reflect.New(typ).Elem()) != nil {
				return b, fmt.Errorf("invalid default for %q", a.Name)
			}
			b.defaults[a.Name] = raw
		}
	}
	return b, nil
}

func fieldKind(typ reflect.Type, multiple bool) string {
	if multiple {
		if typ.Kind() != reflect.Slice || typ.Name() != "" {
			return ""
		}
		typ = typ.Elem()
	}
	switch typ {
	case reflect.TypeFor[string]():
		return "str"
	case reflect.TypeFor[int](), reflect.TypeFor[int64]():
		return "int"
	case reflect.TypeFor[bool]():
		return "bool"
	case reflect.TypeFor[File]():
		return "file"
	}
	return ""
}

func inferArg(name string, f reflect.StructField) (Arg, error) {
	a := Arg{Name: name, Description: f.Tag.Get("description"), Multiple: f.Type.Kind() == reflect.Slice}
	a.Kind = fieldKind(f.Type, a.Multiple)
	if flags, ok := f.Tag.Lookup("sb"); ok {
		for flag := range strings.SplitSeq(flags, ",") {
			switch flag {
			case "required":
				a.Required = true
			case "positional":
				a.Positional = true
			default:
				return a, fmt.Errorf("unknown sb flag %q", flag)
			}
		}
	}
	if value, ok := f.Tag.Lookup("default"); ok {
		a.Default = jsontext.Value(value)
	}
	return a, nil
}
