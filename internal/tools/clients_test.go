package tools

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

// A controller failure while looking up a client is reported as such, not as
// "not known to the controller".
func TestClientLookupReportsControllerErrors(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("GET", `^/api/s/default/stat/user/aa:bb:cc:00:00:09$`, func(any, []string, url.Values) (int, any) {
		return 500, ojson.New("meta", ojson.New("rc", "error", "msg", "api.err.Internal"))
	})
	out := env.callErr("unifi_update_client", `{"mac":"aa:bb:cc:00:00:09","name":"Printer"}`)
	if strings.Contains(out, "not known to the controller") || !strings.Contains(out, "500") {
		t.Errorf("error: %s", out)
	}
	env.mock.On("GET", `^/api/s/default/stat/user/aa:bb:cc:00:00:0a$`, func(any, []string, url.Values) (int, any) {
		return 400, ojson.New("meta", ojson.New("rc", "error", "msg", "api.err.UnknownUser"))
	})
	contains(t, "unknown", env.callErr("unifi_update_client", `{"mac":"aa:bb:cc:00:00:0a","name":"Printer"}`), "not known to the controller")
}

// A 0 kbps cap is refused: -1 means unlimited.
func TestBandwidthProfileRefusesZero(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	contains(t, "zero", env.callErr("unifi_save_bandwidth_profile", `{"name":"Guests","download_kbps":0}`), "download_kbps must be -1 (unlimited) or a rate of at least 1 kbps")
}
