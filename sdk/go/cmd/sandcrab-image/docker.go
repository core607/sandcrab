package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxTar = 1 << 30

type bounded struct {
	dst  io.Writer
	left int64
}

func (b *bounded) Write(p []byte) (int, error) {
	if int64(len(p)) > b.left {
		return 0, errors.New("output exceeds byte limit")
	}
	n, err := b.dst.Write(p)
	b.left -= int64(n)
	return n, err
}

func (o options) prepare(ctx context.Context, kind, source string) error {
	dir := ""
	if o.output != "" {
		if _, err := os.Lstat(o.output); err == nil {
			return os.ErrExist
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		dir = filepath.Dir(o.output)
	}
	f, err := os.CreateTemp(dir, ".sandcrab-root-*.tar")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	out := &bounded{f, maxTar}
	if kind == "archive" {
		info, err := os.Lstat(source)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxTar {
			return errors.New("expected a regular plain tar up to 1 GiB")
		}
		src, err := os.Open(source)
		if err != nil {
			return err
		}
		defer src.Close()
		if _, err := io.Copy(out, src); err != nil {
			return err
		}
	} else if err := o.image(ctx, kind, source, out); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := validate(ctx, f); err != nil {
		return fmt.Errorf("invalid rootfs: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if o.output != "" {
		return os.Link(f.Name(), o.output)
	}
	name, err := filepath.Abs(f.Name())
	if err != nil {
		return err
	}
	return o.publish(ctx, "import", []string{name})
}

var imageRef = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*(@sha256:[a-f0-9]{64})?$`)

func dockerValue(ctx context.Context, args ...string) (string, error) {
	var buf bytes.Buffer
	err := execute(ctx, &bounded{&buf, 4096}, "docker", args...)
	return strings.TrimSpace(buf.String()), err
}

func (o options) image(ctx context.Context, kind, source string, out io.Writer) (err error) {
	if o.platform != "linux/amd64" && o.platform != "linux/arm64" {
		return errors.New("expected linux/amd64 or linux/arm64")
	}
	if kind == "build" {
		dir, err := directory(source)
		if err != nil {
			return err
		}
		file, err := os.Lstat(filepath.Join(dir, "Dockerfile"))
		if err != nil || !file.Mode().IsRegular() {
			return errors.New("build requires a local Dockerfile")
		}
		return execute(ctx, out, "docker", "buildx", "build", "--platform", o.platform, "--output", "type=tar,dest=-", dir)
	}
	if !imageRef.MatchString(source) {
		return errors.New("invalid image reference")
	}
	if kind == "pull" {
		if !strings.Contains(source, "@sha256:") {
			return errors.New("pull requires NAME@sha256:HASH")
		}
		if err := execute(ctx, os.Stderr, "docker", "pull", "--platform", o.platform, source); err != nil {
			return err
		}
	}
	metadata, err := dockerValue(ctx, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}} {{.Id}}", source)
	if err != nil {
		return err
	}
	platform, id, ok := strings.Cut(metadata, " sha256:")
	if !ok || !digest.MatchString(id) {
		return errors.New("invalid image ID")
	}
	// A multi-platform image may expose only the index ID until a platform is selected.
	// Its platform-specific manifest digest need not be a local Docker image ID.
	if platform == "/" {
		platform, err = dockerValue(ctx, "image", "inspect", "--platform", o.platform, "--format", "{{.Os}}/{{.Architecture}}", "sha256:"+id)
		if err != nil {
			return err
		}
	}
	if platform != o.platform {
		return errors.New("image platform or ID mismatch")
	}

	// Pin the inspected image even if its local tag moves. Never start this container.
	container, err := dockerValue(ctx, "create", "--network=none", "--pull=never", "--platform", platform, "--entrypoint=/bin/false", "sha256:"+id)
	if err != nil || !digest.MatchString(container) {
		return fmt.Errorf("check Docker for an unfinished container from image %s: %w", id, errors.Join(err, errors.New("no valid container receipt")))
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if failure := execute(cleanup, io.Discard, "docker", "rm", "--volumes", container); failure != nil {
			err = errors.Join(err, fmt.Errorf("inspect temporary container %s: %w", container, failure))
		}
	}()
	return execute(ctx, out, "docker", "export", container)
}
