package sandcrab

import (
	"context"
	"encoding/json/jsontext"
	"errors"
	"net/http"
	"slices"
	"time"
)

// ErrVolumeExists means this creation granted no new ownership.
// Never delete the existing volume on the strength of this response.
var ErrVolumeExists = errors.New("volume ID already exists")

type profileInfo struct {
	HostCalls          *bool          `json:"hostCalls"`
	ReduceHostMetadata bool           `json:"reduceHostMetadata"`
	Network            jsontext.Value `json:"network"`
	SessionTTLMillis   int            `json:"sessionTtlMillis"`
	TimeoutMillis      int            `json:"timeoutMillis"`
	OutputLimitBytes   int            `json:"outputLimitBytes"`
	TransferBytes      int            `json:"transferBytes"`
}

// OfflineProfile binds a consumer to a release and offline profile. HostCalls
// must match exactly. Other requirements can only tighten the admission check.
type OfflineProfile struct {
	Name, Release                                 string
	HostCalls, ReduceHostMetadata, RequireVolumes bool
}

type offlineInfo struct {
	Info
	Files struct {
		Available bool `json:"available"`
	} `json:"files"`
	Profiles map[string]profileInfo `json:"profiles"`
}

func (c *Client) readOffline(ctx context.Context, want OfflineProfile) (offlineInfo, profileInfo, error) {
	var info offlineInfo
	readErr := c.do(ctx, "info", nil, &info)
	if err := info.verify(readErr); err != nil {
		return offlineInfo{}, profileInfo{}, err
	}
	p, ok := info.Profiles[want.Name]
	if !ok || want.Name == "" || want.Release == "" || info.ReleaseVersion != want.Release ||
		p.HostCalls == nil || *p.HostCalls != want.HostCalls || string(p.Network) != `"none"` ||
		want.ReduceHostMetadata && !p.ReduceHostMetadata ||
		p.SessionTTLMillis < 100 || p.TimeoutMillis < 1 || p.OutputLimitBytes < 1 || p.TransferBytes < 1 ||
		!info.Files.Available || !slices.Contains(info.Capabilities, "sessions") || !slices.Contains(info.Capabilities, "files") ||
		want.HostCalls && !slices.Contains(info.Capabilities, "calls") ||
		want.RequireVolumes && !slices.Contains(info.Capabilities, "volumes") {
		return offlineInfo{}, profileInfo{}, errors.New("offline profile or service requirements not met")
	}
	return info, p, nil
}

func (c *Client) offline(ctx context.Context, want OfflineProfile) (string, profileInfo, error) {
	info, p, err := c.readOffline(ctx, want)
	return info.ServerID, p, err
}

// OfflineInfo samples admission and verifies the exact offline profile in
// one request. Placement never reserves capacity or replaces live admission.
func (c *Client) OfflineInfo(ctx context.Context, want OfflineProfile) (Info, error) {
	info, _, err := c.bounded().readOffline(ctx, want)
	if err != nil {
		return Info{}, err
	}
	info.Info.Profiles = make(map[string]profileFeatures, len(info.Profiles))
	for name, p := range info.Profiles {
		info.Info.Profiles[name] = profileFeatures{p.HostCalls != nil && *p.HostCalls, p.ReduceHostMetadata}
	}
	return info.Info, nil
}

func (c *Client) bounded() *Client { return &Client{transport: c.transport, controlBytes: 256 << 10} }

// CheckOffline verifies live capabilities without allocating a session.
func (c *Client) CheckOffline(ctx context.Context, p OfflineProfile) error {
	_, _, err := c.bounded().offline(ctx, p)
	return err
}

// Volume names an independently allocated volume on one installation.
// Keep the accepted limits for later identity checks across configuration changes.
type Volume struct {
	ID         string `json:"id"`
	Profile    string `json:"profile"`
	ByteLimit  int64  `json:"byteLimit"`
	InodeLimit int64  `json:"inodeLimit"`
}

type volumeRecord struct {
	Volume
	State        string `json:"state"`
	WorkspaceKey string `json:"workspaceKey"`
	CloneFrom    string `json:"cloneFrom"`
}

func (v volumeRecord) matches(want Volume) bool {
	return v.ID == want.ID && v.Profile == want.Profile && v.WorkspaceKey == "" && v.CloneFrom == "" &&
		v.ByteLimit > 0 && v.InodeLimit > 0 && (want.ByteLimit == 0 || v.Volume == want)
}

func (c *Client) waitVolume(ctx context.Context, want Volume, v volumeRecord) (volumeRecord, error) {
	for {
		if !v.matches(want) {
			return v, errors.New("unexpected volume identity or limits")
		}
		switch v.State {
		case "ready", "deleted", "failed":
			return v, nil
		case "creating", "deleting", "closing":
		default:
			return v, errors.New("invalid volume state")
		}
		want = v.Volume
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
		v = volumeRecord{}
		if err := c.receive(ctx, "volumes/"+want.ID, nil, &v, http.StatusOK); err != nil {
			return v, err
		}
	}
}

// CreateVolume requests the node's default byte and inode limits. Record a
// fresh UUID before calling. Never treat a replay as a fresh allocation.
func (c *Client) CreateVolume(ctx context.Context, p OfflineProfile, id string) (Volume, error) {
	if !uuid.MatchString(id) {
		return Volume{}, errors.New("invalid volume ID")
	}
	c = c.bounded()
	p.RequireVolumes = true
	epoch, _, err := c.offline(ctx, p)
	if err != nil {
		return Volume{}, err
	}
	var v volumeRecord
	body := map[string]string{"id": id, "serverId": epoch, "profile": p.Name}
	status, err := c.receiveStatus(ctx, "volumes", body, &v, 0)
	if err != nil {
		if api, ok := err.(*APIError); ok && api.Status == http.StatusConflict && api.Code == "ID_CONFLICT" {
			return Volume{}, errors.Join(ErrVolumeExists, err)
		}
		return Volume{}, err
	}
	want := Volume{ID: id, Profile: p.Name}
	if status == http.StatusOK && v.matches(want) {
		switch v.State {
		case "creating", "ready", "deleting", "deleted", "failed", "closing":
			return Volume{}, ErrVolumeExists
		}
	}
	if status != http.StatusAccepted {
		return Volume{}, &UncertainError{"volumes", errors.New("unexpected volume creation response")}
	}
	v, err = c.waitVolume(ctx, want, v)
	if err != nil {
		return Volume{}, &UncertainError{"volumes", err}
	}
	if v.State != "ready" {
		return Volume{}, errors.New("volume did not become ready")
	}
	return v.Volume, nil
}

func missing(err error, code string) bool {
	api, ok := errors.AsType[*APIError](err)
	return ok && api.Status == 404 && api.Code == code
}

// DeleteVolume confirms deletion and metadata cleanup on the original node.
// Both limits may be zero when reconciling a lost create receipt. In that
// case the first matching record fixes the limits for the remaining checks.
func (c *Client) DeleteVolume(ctx context.Context, want Volume) error {
	if !uuid.MatchString(want.ID) || want.Profile == "" || (want.ByteLimit == 0) != (want.InodeLimit == 0) || want.ByteLimit < 0 || want.InodeLimit < 0 {
		return errors.New("invalid volume identity")
	}
	c = c.bounded()
	path := "volumes/" + want.ID
	var v volumeRecord
	if err := c.receive(ctx, path, nil, &v, http.StatusOK); err != nil {
		if missing(err, "VOLUME_NOT_FOUND") {
			return nil
		}
		return err
	}
	v, err := c.waitVolume(ctx, want, v)
	if err != nil {
		return err
	}
	if v.State == "ready" {
		want = v.Volume
		v = volumeRecord{}
		if err := c.receive(ctx, path+"/delete", struct{}{}, &v, http.StatusAccepted); err != nil {
			return err
		}
		v, err = c.waitVolume(ctx, want, v)
		if err != nil {
			return &UncertainError{path + "/delete", err}
		}
		if v.State != "deleted" {
			return errors.New("volume deletion not confirmed")
		}
	}
	err = c.forget(ctx, path+"/forget")
	if missing(err, "VOLUME_NOT_FOUND") {
		return nil
	}
	return err
}
