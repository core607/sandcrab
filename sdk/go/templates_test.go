package sandcrab

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestEnsureTemplate(t *testing.T) {
	const content = "fixture"
	tree := strings.Repeat("b", 64)
	for _, scenario := range []string{"hit", "miss", "denied", "unrelated 404", "wrong tree", "interrupted", "mismatch", "uncertain"} {
		t.Run(scenario, func(t *testing.T) {
			var posts atomic.Int32
			c := fixture(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					if r.URL.Path != "/v1/templates/"+tree {
						t.Error(r.URL.Path)
					}
					switch scenario {
					case "hit":
						fmt.Fprintf(w, `{"id":%q}`, tree)
					case "denied":
						http.Error(w, `{"error":{"code":"FORBIDDEN"}}`, 403)
					case "unrelated 404":
						http.Error(w, `{"error":{"code":"OTHER"}}`, 404)
					default:
						http.Error(w, `{"error":{"code":"TEMPLATE_NOT_FOUND"}}`, 404)
					}
					return
				}
				posts.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || string(body) != content || r.ContentLength != int64(len(content)) ||
					r.URL.RequestURI() != "/v1/templates?profile=python&expectedId="+tree || r.Header.Get("Content-Type") != "application/x-tar" {
					t.Error("wrong template import")
				}
				switch scenario {
				case "wrong tree":
					fmt.Fprint(w, `{"id":"other"}`)
				case "interrupted":
					fmt.Fprint(w, `{"id":`)
				case "mismatch":
					http.Error(w, `{"error":{"code":"TEMPLATE_ID_MISMATCH"}}`, 409)
				case "uncertain":
					http.Error(w, `{"error":{"code":"TEMPLATE_STATE_UNCERTAIN"}}`, 503)
				default:
					fmt.Fprintf(w, `{"id":%q}`, tree)
				}
			})
			err := c.EnsureTemplate(t.Context(), "python", tree, strings.NewReader(content), int64(len(content)))
			post := scenario != "hit" && scenario != "denied" && scenario != "unrelated 404"
			if posts.Load() > 1 || (posts.Load() == 1) != post || (err == nil) != (scenario == "hit" || scenario == "miss") {
				t.Fatal("unexpected transmission or result", posts.Load(), err)
			}
			_, uncertain := errors.AsType[*UncertainError](err)
			if uncertain != (scenario == "interrupted" || scenario == "wrong tree" || scenario == "uncertain") {
				t.Fatal("uncertain outcome", err)
			}
		})
	}
}

func TestTemplateRefusalsBeforeContact(t *testing.T) {
	var c Client
	for _, tt := range []struct {
		id   string
		size int64
	}{{"../other", 1}, {strings.Repeat("b", 64), 0}, {strings.Repeat("b", 64), 64<<20 + 1}} {
		if err := c.EnsureTemplate(t.Context(), "python", tt.id, strings.NewReader(""), tt.size); err == nil {
			t.Fatal("invalid transfer accepted")
		}
	}
}
