package sandcrab

import (
	"context"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
)

var treeID = regexp.MustCompile(`^[0-9a-f]{64}$`)

// HasTemplate queries one node's normalized tree ID. A positive result
// does not pin files. Opening a session still checks the selected profile.
func (c *Client) HasTemplate(ctx context.Context, id string) (bool, error) {
	if !treeID.MatchString(id) {
		return false, errors.New("invalid template ID")
	}
	res, err := c.request(ctx, "templates/"+id, nil)
	if err != nil {
		if api, ok := errors.AsType[*APIError](err); ok && api.Status == 404 && api.Code == "TEMPLATE_NOT_FOUND" {
			return false, nil
		}
		return false, err
	}
	if err := templateReceipt(res, id); err != nil {
		return false, err
	}
	return true, nil
}

// EnsureTemplate transfers a prepared plain tar only on a confirmed cache miss.
// Obtain id from a trusted native import or capture, not from the tar byte hash.
// For an uncertain result reconcile with HasTemplate before any further write.
func (c *Client) EnsureTemplate(ctx context.Context, profile, id string, archive io.ReaderAt, size int64) error {
	if len(profile) == 0 || len(profile) > 128 || archive == nil || size <= 0 || size > 64<<20 {
		return errors.New("expected a profile and a plain tar of at most 64 MiB")
	}
	if exists, err := c.HasTemplate(ctx, id); err != nil || exists {
		return err
	}
	path := "templates?profile=" + url.QueryEscape(profile) + "&expectedId=" + id
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://sandcrab/v1/"+path, io.NewSectionReader(archive, 0, size))
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/x-tar")
	res, err := c.roundTrip(req)
	if err == nil {
		err = templateReceipt(res, id)
	} else if api, ok := errors.AsType[*APIError](err); ok && api.Code != "TEMPLATE_STATE_UNCERTAIN" {
		return err
	}
	if err != nil {
		return &UncertainError{path, err}
	}
	return nil
}

func templateReceipt(res *http.Response, id string) error {
	defer res.Body.Close()
	var tree struct {
		ID string `json:"id"`
	}
	if res.StatusCode != http.StatusOK || res.ContentLength < 1 || res.ContentLength > 65536 {
		return errors.New("invalid template response")
	}
	if err := json.UnmarshalRead(res.Body, &tree); err != nil {
		return err
	}
	if tree.ID != id {
		return errors.New("unexpected template identity")
	}
	return nil
}
