// Command sandcrab-image prepares operator-selected roots for the native template CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"time"
)

const usage = `sandcrab-image [OPTIONS] SOURCE INPUT

Sources:
  docker IMAGE           export a local Linux image without starting it
  pull NAME@sha256:HASH  pull a pinned image, then export it
  build DIRECTORY        run a trusted Dockerfile using a local context
  archive FILE           import a prepared plain rootfs tar
  root DIRECTORY         import an unpacked Linux root
  tools DIRECTORY        import a tree of additional files
  compose BASE_ID TOOL_ID [TOOL_ID ...]  reuse published trees in order
`

type options struct {
	binary, socket, endpoint, token, profile string
	output, platform, expected               string
	timeout                                  time.Duration
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "sandcrab-image:", err)
		os.Exit(1)
	}
}

var digest = regexp.MustCompile(`^[0-9a-f]{64}$`)

func run(ctx context.Context, args []string) error {
	var o options
	fs := flag.NewFlagSet("sandcrab-image", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage); fs.PrintDefaults() }
	fs.StringVar(&o.binary, "sandcrab", "sandcrab", "native CLI path")
	fs.StringVar(&o.socket, "socket", "", "Unix control socket")
	fs.StringVar(&o.endpoint, "endpoint", "", "native loopback URL")
	fs.StringVar(&o.token, "token-file", "", "loopback token file")
	fs.StringVar(&o.profile, "profile", "", "template execution profile")
	fs.StringVar(&o.expected, "expected-id", "", "require this normalized template ID on import")
	fs.StringVar(&o.output, "output", "", "write a new plain tar instead of importing (docker, pull, build)")
	fs.StringVar(&o.platform, "platform", "linux/"+runtime.GOARCH, "target Linux image platform")
	fs.DurationVar(&o.timeout, "timeout", 10*time.Minute, "overall command deadline")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 2 || (fs.Arg(0) != "compose" && fs.NArg() != 2) {
		return errors.New(usage)
	}
	if o.timeout <= 0 || (o.socket != "" && (o.endpoint != "" || o.token != "")) {
		return errors.New("invalid timeout or conflicting connection options")
	}
	if o.expected != "" && !digest.MatchString(o.expected) {
		return errors.New("expected-id must be 64 lowercase hexadecimal digits")
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	kind, source := fs.Arg(0), fs.Arg(1)
	image := kind == "docker" || kind == "pull" || kind == "build"
	publication := o.expected != "" || o.profile != "" || o.socket != "" || o.endpoint != "" || o.token != ""
	if o.output != "" && (!image || publication) {
		return errors.New("--output requires an image source without publication options")
	}
	switch kind {
	case "compose":
		layers := fs.Args()[1:]
		if len(layers) < 2 || len(layers) > 16 || o.profile != "" || o.expected != "" {
			return errors.New("compose needs 2 to 16 tree IDs and no import options")
		}
		seen := map[string]bool{}
		for _, id := range layers {
			if !digest.MatchString(id) || seen[id] {
				return errors.New("expected distinct tree IDs")
			}
			seen[id] = true
		}
		return o.publish(ctx, "compose", layers)
	case "root", "tools":
		dir, err := directory(source)
		if err != nil {
			return err
		}
		if kind == "root" {
			root, err := os.OpenRoot(dir)
			if err != nil {
				return err
			}
			defer root.Close()
			file, err := root.Stat("bin/bash")
			if err != nil || !file.Mode().IsRegular() || file.Mode().Perm()&0100 == 0 || file.Size() == 0 {
				return errors.New("root needs executable /bin/bash")
			}
		}
		return o.publish(ctx, "import", []string{"--directory", dir})
	case "archive", "docker", "pull", "build":
		return o.prepare(ctx, kind, source)
	default:
		return errors.New(usage)
	}
}

func directory(source string) (string, error) {
	dir, err := filepath.Abs(source)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return "", errors.New("expected local directory")
	}
	return dir, nil
}

func execute(ctx context.Context, out io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = out, os.Stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%s %s: %w", name, args[0], err)
	}
	return nil
}

func (o options) publish(ctx context.Context, op string, sources []string) error {
	args := []string{"template", op}
	if o.socket != "" {
		args = append(args, "--socket", o.socket)
	}
	if o.endpoint != "" {
		args = append(args, "--endpoint", o.endpoint)
	}
	if o.token != "" {
		args = append(args, "--token-file", o.token)
	}
	if o.profile != "" {
		args = append(args, "--profile", o.profile)
	}
	if o.expected != "" {
		args = append(args, "--expected-id", o.expected)
	}
	if err := execute(ctx, os.Stdout, o.binary, append(args, sources...)...); err != nil {
		return fmt.Errorf("inspect the template catalog before retrying: %w", err)
	}
	return nil
}
