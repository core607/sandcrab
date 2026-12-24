// Package manager routes caller-owned keys to operator-approved Sandcrab nodes on Linux.
package manager

import (
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"

	sandcrab "github.com/core607/sandcrab/sdk/go"
)

const maxBinding = 16 << 10

var (
	epochID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// ErrNoCapacity means no eligible node reported a free sandbox.
	ErrNoCapacity = errors.New("no eligible node with free sandbox capacity")
	ErrUnbound    = errors.New("no node binding")
	ErrRetired    = errors.New("retired node binding")
)

type Node struct {
	ID, Socket, Profile string
	Drain               bool
}

type Key struct{ Tenant, Workspace string }

type Requirements struct {
	Isolation                     string // Must be "native".
	Release                       string // Required for offline placement.
	Offline                       bool   // Enforce all offline execution checks before ranking.
	HostCalls, ReduceHostMetadata bool
	Capabilities                  []string
}

// Binding survives daemon restarts. ID identifies the scoped key within this store.
type Binding struct{ ID, NodeID, Socket, Profile, InitialServerID string }

type Route struct {
	Binding
	ServerID string // Current epoch for new operations only.
	Created  bool   // This call won the initial placement.
}

type Manager struct {
	root    string
	nodes   []Node
	clients map[string]*sandcrab.Client
	timeout time.Duration
}

// New snapshots operator configuration. All managers must share a private local directory.
func New(root string, nodes []Node, timeout time.Duration) (*Manager, error) {
	d, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || !d.IsDir() ||
		d.Mode().Perm() != 0700 || d.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("expected an absolute, owned 0700 directory")
	}
	if len(nodes) == 0 || timeout <= 0 {
		return nil, errors.New("nodes and positive probe timeout required")
	}
	clients, sockets := map[string]*sandcrab.Client{}, map[string]bool{}
	for _, n := range nodes {
		client, err := sandcrab.NewClient(n.Socket)
		if n.ID == "" || n.Profile == "" || err != nil || filepath.Clean(n.Socket) != n.Socket ||
			clients[n.ID] != nil || sockets[n.Socket] {
			return nil, errors.New("invalid node or duplicate ID or socket")
		}
		clients[n.ID], sockets[n.Socket] = client, true
	}
	return &Manager{root, slices.Clone(nodes), clients, timeout}, nil
}

// Heartbeat reads fresh native info, even for a draining node.
func (m *Manager) Heartbeat(ctx context.Context, nodeID string) (sandcrab.Info, error) {
	c := m.clients[nodeID]
	if c == nil {
		return sandcrab.Info{}, errors.New("unknown node")
	}
	ctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	return c.Info(ctx)
}

func (m *Manager) probe(ctx context.Context, n Node, req Requirements) (sandcrab.Info, error) {
	var info sandcrab.Info
	var err error
	if req.Offline {
		ctx, cancel := context.WithTimeout(ctx, m.timeout)
		defer cancel()
		info, err = m.clients[n.ID].OfflineInfo(ctx, sandcrab.OfflineProfile{
			Name: n.Profile, Release: req.Release, HostCalls: req.HostCalls,
			ReduceHostMetadata: req.ReduceHostMetadata, RequireVolumes: slices.Contains(req.Capabilities, "volumes"),
		})
	} else {
		info, err = m.Heartbeat(ctx, n.ID)
	}
	if err != nil {
		return info, err
	}
	if req.Release != "" && info.ReleaseVersion != req.Release {
		return info, errors.New("unexpected node release")
	}
	p, ok := info.Profiles[n.Profile]
	if !ok || req.HostCalls && !p.HostCalls || req.ReduceHostMetadata && !p.ReduceHostMetadata {
		return info, errors.New("required profile or profile features unavailable")
	}
	for _, c := range req.Capabilities {
		if !slices.Contains(info.Capabilities, c) {
			return info, fmt.Errorf("missing capability %q", c)
		}
	}
	return info, nil
}

// Resolve binds an unused key or checks its existing node. A failed call can leave a binding.
func (m *Manager) Resolve(ctx context.Context, key Key, req Requirements) (Route, error) {
	return m.route(ctx, key, req, true)
}

// Lookup only checks an existing binding. Missing keys return ErrUnbound.
func (m *Manager) Lookup(ctx context.Context, key Key, req Requirements) (Route, error) {
	return m.route(ctx, key, req, false)
}

func (m *Manager) route(ctx context.Context, key Key, req Requirements, create bool) (Route, error) {
	if req.Isolation != "native" {
		return Route{}, errors.New("only native isolation is available")
	}
	b, err := m.read(key)
	created := false
	if errors.Is(err, ErrUnbound) && create {
		b, err = m.place(ctx, b.ID, req)
		if errors.Is(err, os.ErrExist) {
			b, err = m.read(key)
		} else {
			created = err == nil
		}
	}
	if err != nil {
		return Route{}, err
	}
	if _, err := os.Lstat(filepath.Join(m.root, b.ID+".retired")); err == nil {
		return Route{}, ErrRetired
	} else if !errors.Is(err, os.ErrNotExist) {
		return Route{}, err
	}
	epoch := b.InitialServerID
	if !created {
		i := slices.IndexFunc(m.nodes, func(n Node) bool {
			return n.ID == b.NodeID && n.Socket == b.Socket && n.Profile == b.Profile
		})
		if i < 0 {
			return Route{}, errors.New("bound node removed or reconfigured")
		}
		info, err := m.probe(ctx, m.nodes[i], req)
		epoch = info.ServerID
		if err != nil {
			return Route{}, err
		}
	}
	// A concurrent reader can observe the link before its creator syncs it.
	if err := m.sync(); err != nil {
		return Route{}, err
	}
	if err := ctx.Err(); err != nil {
		return Route{}, err
	}
	return Route{b, epoch, created}, nil
}

func (m *Manager) place(ctx context.Context, id string, req Requirements) (Binding, error) {
	hash, _ := strconv.ParseUint(id[:8], 16, 32)
	start := int(hash % uint64(len(m.nodes)))
	last := errors.New("all nodes draining")
	var best Binding
	var load, size, queue uint64
	full := false
	for i := range m.nodes {
		n := m.nodes[(start+i)%len(m.nodes)]
		if n.Drain {
			continue
		}
		info, err := m.probe(ctx, n, req)
		if ctx.Err() != nil {
			return Binding{}, ctx.Err()
		}
		if err != nil {
			last = err
			continue
		}
		candidate := Binding{id, n.ID, n.Socket, n.Profile, info.ServerID}
		maximum := uint64(info.Limits.MaxSandboxes)
		if info.Admission == nil || maximum == 0 {
			// Prefer measured spare capacity to an unmeasured node.
			if best.ID == "" {
				best = candidate
			}
			continue
		}
		active, waiting := uint64(info.Admission.ActiveSandboxes), uint64(info.Admission.QueuedCommands)
		if active >= maximum {
			full = true
			continue
		}
		// Minimize utilization, then queue depth. Hash order breaks exact ties.
		if size == 0 || active*size < load*maximum || active*size == load*maximum && waiting < queue {
			best, load, size, queue = candidate, active, maximum, waiting
			if active == 0 && waiting == 0 {
				break
			}
		}
	}
	if best.ID != "" {
		return best, m.publish(best)
	}
	if full {
		return Binding{}, ErrNoCapacity
	}
	return Binding{}, fmt.Errorf("no eligible node: %w", last)
}

func (m *Manager) read(key Key) (Binding, error) {
	if key.Tenant == "" || key.Workspace == "" {
		return Binding{}, errors.New("tenant and workspace required")
	}
	raw, err := json.Marshal([2]string{key.Tenant, key.Workspace})
	if err != nil {
		return Binding{}, err
	}
	id := fmt.Sprintf("%x", sha256.Sum256(raw))
	dir, err := os.OpenFile(m.root, syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return Binding{}, err
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), id, syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(filepath.Join(m.root, id+".retired")); err == nil {
			return Binding{}, ErrRetired
		} else if !errors.Is(err, os.ErrNotExist) {
			return Binding{}, err
		}
		return Binding{ID: id}, ErrUnbound
	}
	if err != nil {
		return Binding{}, err
	}
	f := os.NewFile(uintptr(fd), id)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return Binding{}, err
	}
	if info.Mode() != 0600 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > maxBinding {
		return Binding{}, errors.New("expected an owned 0600 regular binding up to 16 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBinding+1))
	if err != nil {
		return Binding{}, err
	}
	var b Binding
	if len(data) > maxBinding || json.Unmarshal(data, &b, json.RejectUnknownMembers(true)) != nil ||
		b.ID != id || b.NodeID == "" || b.Profile == "" || !epochID.MatchString(b.InitialServerID) ||
		!filepath.IsAbs(b.Socket) || filepath.Clean(b.Socket) != b.Socket {
		return Binding{}, errors.New("invalid binding")
	}
	return b, nil
}

// Publish a complete record without replacing a competing process's choice.
func (m *Manager) publish(b Binding) error {
	data, err := json.Marshal(b)
	if err != nil || len(data) > maxBinding {
		return errors.New("binding cannot be encoded within 16 KiB")
	}
	f, err := os.CreateTemp(m.root, ".pin-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Link(f.Name(), filepath.Join(m.root, b.ID))
}

func (m *Manager) sync() error {
	d, err := os.Open(m.root)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Retire permanently disables a binding after the caller has quiesced all users.
// It compares the immutable binding, independent of the daemon's current epoch.
func (m *Manager) Retire(key Key, expected Route) error {
	b, err := m.read(key)
	if err != nil {
		return err
	}
	if b != expected.Binding {
		return errors.New("binding mismatch")
	}
	path := filepath.Join(m.root, b.ID)
	if err := os.Link(path, path+".retired"); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return m.sync()
}
