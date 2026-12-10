package tools

import (
	"strings"
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

func TestCheckIPs(t *testing.T) {
	for _, c := range []struct {
		v4    bool
		pairs []any
		want  string
	}{
		{false, []any{"gateway", "192.0.2.1", "dns", []any{"198.51.100.53", "2001:db8::53"}}, ""},
		{false, []any{"next_hop", "", "forward_ip", nil, "netmask", ojson.Undefined}, ""},
		{true, []any{"fixed_ip", "192.0.2.300"}, `fixed_ip must be an IP address, got "192.0.2.300"`},
		{true, []any{"fixed_ip", "2001:db8::1"}, `fixed_ip must be an IPv4 address, got "2001:db8::1"`},
		{false, []any{"dns", []any{"192.0.2.53", "dns.example"}}, `dns must be an IP address, got "dns.example"`},
		{false, []any{"next_hop", "192.0.2.0/24"}, `next_hop must be an IP address, got "192.0.2.0/24"`},
	} {
		err := checkIPs(c.v4, c.pairs...)
		if (c.want == "" && err != nil) || (c.want != "" && (err == nil || err.Error() != c.want)) {
			t.Errorf("%v: %v (want %q)", c.pairs, err, c.want)
		}
	}
}

// A bad fixed_ip is refused before anything is sent to the controller.
func TestFixedIPIsChecked(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	before := len(env.mock.Requests())
	out := env.callErr("unifi_update_client", `{"mac":"aa:bb:cc:00:00:01","fixed_ip":"192.0.2.999"}`)
	if !strings.Contains(out, `fixed_ip must be an IP address, got "192.0.2.999"`) {
		t.Errorf("error: %s", out)
	}
	if n := len(env.mock.Requests()); n != before {
		t.Errorf("%d requests sent", n-before)
	}
}
