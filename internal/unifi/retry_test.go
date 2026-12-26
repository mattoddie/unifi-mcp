package unifi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptrace"
	"strings"
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/config"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The transport only tries again on a new connection when the first can't have carried the
// request. If that new connection fails, nothing was sent.
func TestNoWarningWhenARetryCannotConnect(t *testing.T) {
	c, err := New(config.Unifi{URL: "https://192.0.2.1", APIKey: "k", ControllerType: config.ControllerUnifiOS, TimeoutMs: 1000})
	if err != nil {
		t.Fatal(err)
	}
	for _, retried := range []bool{false, true} {
		c.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			trace := httptrace.ContextClientTrace(r.Context())
			trace.GetConn("h")
			trace.GotConn(httptrace.GotConnInfo{Reused: true})
			if retried {
				trace.GetConn("h")
			}
			return nil, errors.New("connection lost")
		})
		_, err = c.Request(context.Background(), "POST", "/api/s/default/rest/x", nil)
		if err == nil || strings.Contains(err.Error(), "may have been made") == retried {
			t.Errorf("retried %v: %v", retried, err)
		}
	}
}
