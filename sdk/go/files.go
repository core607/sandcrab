package sandcrab

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// SessionFiles is a file capability scoped to one synchronous call handler.
// The application must authorize paths and limit aggregate transfers.
type SessionFiles struct {
	client   *Client
	session  Ref
	transfer int
	scope    context.Context
}

func (f SessionFiles) permit(name string) bool {
	return f.scope != nil && f.scope.Err() == nil && validFile(name)
}

func validFile(name string) bool {
	if name == "" || !utf8.ValidString(name) || strings.ContainsRune(name, 0) {
		return false
	}
	for p := range strings.SplitSeq(name, "/") {
		if p == "" || p == ".." || p == "." {
			return false
		}
	}
	return true
}

// Upload requires a matching digest and length receipt. A failed
// acknowledgement may follow publication. Never retry it blindly.
func (f SessionFiles) Upload(ctx context.Context, name string, data []byte, replace bool) error {
	if !f.permit(name) || len(data) > f.transfer {
		return errors.New("invalid session upload")
	}
	q := url.Values{"path": {name}, "replace": {strconv.FormatBool(replace)}, "parents": {"true"}}
	path := "sessions/" + f.session.ID + "/files"
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://sandcrab/v1/"+path+"?"+q.Encode(), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := f.client.roundTrip(req)
	if err == nil {
		defer res.Body.Close()
		var ack struct {
			Path   string `json:"path"`
			Bytes  *int   `json:"bytes"`
			SHA256 string `json:"sha256"`
		}
		if res.StatusCode != http.StatusOK || res.ContentLength < 1 || res.ContentLength > 65536 ||
			json.UnmarshalRead(res.Body, &ack) != nil || ack.Path != name || ack.Bytes == nil ||
			*ack.Bytes != len(data) || ack.SHA256 != digest(data) {
			err = errors.New("invalid upload receipt")
		}
	}
	if err != nil {
		return &UncertainError{path, err}
	}
	return nil
}

// Snapshot freezes writers for one file. Separate snapshots need not
// represent the same instant. limit bounds bytes before reading the body.
func (f SessionFiles) Snapshot(ctx context.Context, name string, limit int) ([]byte, error) {
	if !f.permit(name) || limit < 0 {
		return nil, errors.New("invalid session snapshot")
	}
	path := "sessions/" + f.session.ID + "/snapshot"
	res, err := f.client.request(ctx, path, map[string]any{"path": name, "format": "raw", "frozen": true})
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Sandcrab-Server-Id") != f.session.ServerID ||
		res.ContentLength < 0 || res.ContentLength > int64(min(limit, f.transfer)) {
		return nil, errors.New("invalid or oversized session snapshot")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, res.ContentLength+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != res.ContentLength || res.Header.Get("ETag") != strconv.Quote(digest(data)) {
		return nil, errors.New("session snapshot integrity check failed")
	}
	return data, nil
}
