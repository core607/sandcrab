package sandcrab

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

var offline = OfflineProfile{Name: "test", Release: "1.0.0", RequireVolumes: true, ReduceHostMetadata: true}

const testInfo = `{"apiVersion":1,"serverId":"` + server + `","releaseVersion":"1.0.0","files":{"available":true},
"capabilities":["sessions","files","volumes"],"profiles":{"test":{"network":"none","hostCalls":false,"reduceHostMetadata":true,
"timeoutMillis":8000,"outputLimitBytes":32768,"sessionTtlMillis":45000,"transferBytes":2048}}}`

func TestRequireOffline(t *testing.T) {
	for _, replace := range [][2]string{
		{`"none"`, `{"allow":["example.org"]}`},
		{`"hostCalls":false,`, ""}, {`"hostCalls":false`, `"hostCalls":true`},
		{`"available":true`, `"available":false`}, {`"reduceHostMetadata":true`, `"reduceHostMetadata":false`},
		{"1.0.0", "0.9.0"}, {"volumes", "runs"}, {"2048", "0"},
	} {
		c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, strings.Replace(testInfo, replace[0], replace[1], 1))
		})
		if err := c.CheckOffline(t.Context(), offline); err == nil {
			t.Errorf("accepted %v", replace)
		}
	}
}

func TestVolumeDefaultsAndIdentity(t *testing.T) {
	want := Volume{ID: id, Profile: "test", ByteLimit: 8 << 20, InodeLimit: 256}
	for _, mode := range []string{"ok", "replay", "id", "profile", "size", "clone", "key", "during-delete", "lost", "missing"} {
		t.Run(mode, func(t *testing.T) {
			var created, deleting, forgot atomic.Bool
			c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				record := volumeRecord{Volume: want, State: "ready"}
				switch r.Method + " " + r.URL.Path {
				case "GET /v1/info":
					fmt.Fprint(w, testInfo)
					return
				case "POST /v1/volumes":
					var body map[string]string
					if json.UnmarshalRead(r.Body, &body) != nil || len(body) != 3 || body["serverId"] != server || body["profile"] != "test" || body["id"] != id {
						t.Error("unexpected creation plan")
					}
					if mode != "replay" {
						w.WriteHeader(http.StatusAccepted)
					}
					record.State = "creating"
				case "GET /v1/volumes/" + id:
					if created.Swap(true) {
						switch mode {
						case "id":
							record.ID = epoch
						case "profile":
							record.Profile = "other"
						case "size":
							record.InodeLimit++
						case "clone":
							record.CloneFrom = epoch
						case "key":
							record.WorkspaceKey = "other"
						case "missing":
							w.WriteHeader(404)
							fmt.Fprint(w, `{"error":{"code":"VOLUME_NOT_FOUND"}}`)
							return
						}
					}
				case "POST /v1/volumes/" + id + "/delete":
					deleting.Store(true)
					w.WriteHeader(http.StatusAccepted)
					record.State = "deleted"
					if mode == "during-delete" {
						record.ByteLimit *= 2
					}
				case "POST /v1/volumes/" + id + "/forget":
					forgot.Store(true)
					fmt.Fprintf(w, `{"forgotten":%t}`, mode != "lost")
					return
				default:
					t.Error(r.URL.Path)
				}
				if err := json.MarshalWrite(w, record); err != nil {
					t.Error(err)
				}
			})
			v, err := c.CreateVolume(t.Context(), offline, id)
			if mode == "replay" {
				if _, ok := errors.AsType[*UncertainError](err); !ok {
					t.Fatal(err)
				}
				return
			}
			if err != nil || v != want {
				t.Fatal(v, err)
			}
			err = c.DeleteVolume(t.Context(), v)
			good := mode == "ok" || mode == "missing"
			if (err == nil) != good || deleting.Load() != (mode == "ok" || mode == "during-delete" || mode == "lost") || forgot.Load() != (mode == "ok" || mode == "lost") {
				t.Fatal(err, deleting.Load(), forgot.Load())
			}
		})
	}
}
