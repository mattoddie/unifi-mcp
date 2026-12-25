package tools

import (
	"net/url"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi/unifitest"
)

// noQuestion lists the delete tools that don't ask on purpose: what they delete is a few
// settings that are easy to put back, or a voucher or an admin that can be issued or invited
// again.
var noQuestion = map[string]bool{
	"unifi_delete_acl_rule":          true,
	"unifi_delete_ap_group":          true,
	"unifi_delete_bandwidth_profile": true,
	"unifi_delete_content_filter":    true,
	"unifi_delete_dns_record":        true,
	"unifi_delete_firewall_group":    true,
	"unifi_delete_firewall_policy":   true,
	"unifi_delete_firewall_rule":     true,
	"unifi_delete_firewall_zone":     true,
	"unifi_delete_nat_rule":          true,
	"unifi_delete_oon_policy":        true,
	"unifi_delete_port_forward":      true,
	"unifi_delete_port_profile":      true,
	"unifi_delete_qos_rule":          true,
	"unifi_delete_route":             true,
	"unifi_delete_traffic_route":     true,
	"unifi_delete_traffic_rule":      true,
	"unifi_revoke_admin":             true,
	"unifi_revoke_voucher":           true,
}

var toolQuestions = []struct{ tool, args, question string }{
	{"unifi_delete_site", `{"site_name":"branch"}`, `Permanently delete the site "Branch office" (branch) and everything set up on it: its networks, WiFi, VPNs, firewall rules and other settings, and its clients and history? This can't be undone.`},
	{"unifi_forget_device", `{"mac":"AA-BB-CC-00-00-02"}`, `Forget the device "Lounge AP" ("U7PRO", aa:bb:cc:00:00:02) on site default? It is reset to factory settings: its name, ports, radios and other settings are lost, everything connected through it can go offline, and it must be adopted and set up again. This can't be undone.`},
	{"unifi_forget_clients", `{"macs":["11-22-33-44-55-66","11:22:33:44:55:66","11:22:33:44:55:77","11:22:33:44:55:88"]}`, `Forget 3 clients on site default for good, losing names, notes, fixed IPs, access point locks, blocks and statistics? This can't be undone. To forget: "NAS" (11:22:33:44:55:66) with fixed IP 192.0.2.5, "phone\nx" (11:22:33:44:55:77), 11:22:33:44:55:88 (not known to the controller).`},
	{"unifi_delete_backup", `{"filename":"autobackup_9.0.unf"}`, `Permanently delete the controller backup "autobackup_9.0.unf" made at 2023-11-14T22:13:20.000Z (site default)? It can't be restored from afterwards. This can't be undone.`},
	{"unifi_delete_network", `{"id":"net-iot"}`, `Permanently delete the network "IoT" (id net-iot, VLAN 20, 192.0.2.1/24) on site default? Its addressing, DHCP and other settings are lost, and devices on it lose their connection. This can't be undone.`},
	{"unifi_delete_network", `{"id":"net-flat"}`, `Permanently delete the network "Flat" (id net-flat) on site default? Its addressing, DHCP and other settings are lost, and devices on it lose their connection. This can't be undone.`},
	{"unifi_delete_hotspot_operator", `{"id":"op1"}`, `Permanently delete the hotspot operator "Front desk" (id op1) on site default? Its password is lost, and whoever uses it can no longer sign in to the hotspot manager. This can't be undone.`},
	{"unifi_delete_wlan", `{"id":"w1"}`, `Permanently delete the WiFi network "Home" (id w1) on site default? Its password and other settings are lost, and devices using it are disconnected. This can't be undone.`},
	{"unifi_delete_vpn", `{"id":"net-wg"}`, `Permanently delete the VPN "Road" (id net-wg, wireguard-server) on site default? Its keys, passwords and other settings are lost, and everything connected through it drops. This can't be undone: a new VPN has new keys, so the other end needs setting up again.`},
	{"unifi_delete_radius_profile", `{"id":"rp1"}`, `Permanently delete the RADIUS profile "NPS" (id rp1) on site default? Its servers and their shared secrets are lost, and WiFi, switch ports and VPNs that use it can stop letting people in. This can't be undone.`},
	{"unifi_delete_radius_account", `{"id":"acc1"}`, `Permanently delete the RADIUS account "sam" (id acc1) on site default? Its password is lost, and whoever uses it can no longer sign in to the VPN or WiFi. This can't be undone.`},
}

// changes are the requests that change something: not a GET, nor the POST that lists backups.
func changes(m *unifitest.Mock) int {
	n := 0
	for _, r := range m.Requests() {
		if r.Method != "GET" && ojson.Get(r.Body, "cmd") != "list-backups" {
			n++
		}
	}
	return n
}

func confirmEnv(t *testing.T) *testEnv {
	env := newSwitchEnv(t).testEnv
	env.mock.
		Seed("rest", "user", `[{"_id":"u1","mac":"11:22:33:44:55:66","name":"NAS","hostname":"nas","use_fixedip":true,"fixed_ip":"192.0.2.5"},{"_id":"u2","mac":"11:22:33:44:55:77","hostname":"phone\nx"}]`).
		Seed("rest", "networkconf", `[{"_id":"net-iot","name":"IoT","purpose":"corporate","vlan":20,"ip_subnet":"192.0.2.1/24"},{"_id":"net-flat","name":"Flat","purpose":"corporate","vlan":30,"vlan_enabled":false},{"_id":"net-wg","name":"Road","purpose":"remote-user-vpn","vpn_type":"wireguard-server"}]`).
		Seed("rest", "wlanconf", `[{"_id":"w1","name":"Home","x_passphrase":"hunter22"}]`).
		Seed("rest", "radiusprofile", `[{"_id":"rp1","name":"NPS"}]`).
		Seed("rest", "hotspotop", `[{"_id":"op1","name":"Front desk","x_password":"pw"}]`).
		Seed("rest", "account", `[{"_id":"acc1","name":"sam","x_password":"pw"}]`).
		On("POST", `^/api/s/default/cmd/backup$`, func(body any, _ []string, _ url.Values) (int, any) {
			if ojson.Get(body, "cmd") == "list-backups" {
				return unifitest.OK(js(`[{"filename":"autobackup_9.0.unf","time":1700000000000}]`))
			}
			return unifitest.OK([]any{})
		})
	return env
}

func TestToolsAskFirst(t *testing.T) {
	for _, tc := range toolQuestions {
		t.Run(tc.tool, func(t *testing.T) {
			env := confirmEnv(t)
			var asked []string
			yes := false
			s := connectAnswering(t, env.client, toolOptions(true, true), func(q string) *mcp.ElicitResult {
				asked = append(asked, q)
				return accept(yes)
			})
			env.mock.ClearRequests()

			dry := js(tc.args).(*Obj).Set("dry_run", true)
			if callWith(t, s, tc.tool, dry); len(asked) != 0 || changes(env.mock) != 0 {
				t.Fatalf("a dry run asked %q and sent %d changes", asked, changes(env.mock))
			}
			res := callWith(t, s, tc.tool, tc.args)
			if len(asked) != 1 || asked[0] != tc.question {
				t.Fatalf("asked\n%q\nwant\n%q", asked, tc.question)
			}
			if get(res, "done") != false || changes(env.mock) != 0 {
				t.Fatalf("after a no: %v, %d changes sent", res, changes(env.mock))
			}
			yes = true
			if callWith(t, s, tc.tool, tc.args); changes(env.mock) != 1 {
				t.Fatalf("after a yes: %d changes sent, want 1", changes(env.mock))
			}
		})
	}
}

func TestToolsNeedConfirmWhenClientCannotAsk(t *testing.T) {
	for _, tc := range toolQuestions {
		env := confirmEnv(t)
		s := connectAnswering(t, env.client, toolOptions(true, true), nil)
		env.mock.ClearRequests()
		res := callRaw(t, s, tc.tool, tc.args)
		if !res.IsError || !strings.HasSuffix(text(res), tc.question) || changes(env.mock) != 0 {
			t.Errorf("%s without confirm: %d changes sent, %s", tc.tool, changes(env.mock), text(res))
		}
		callWith(t, s, tc.tool, js(tc.args).(*Obj).Set("confirm", true))
		if changes(env.mock) != 1 {
			t.Errorf("%s with confirm: %d changes sent", tc.tool, changes(env.mock))
		}
	}
}

// Every delete tool asks, or is in noQuestion on purpose.
func TestEveryDeleteToolAsksOrIsListed(t *testing.T) {
	asks := map[string]bool{}
	for _, tc := range toolQuestions {
		asks[tc.tool] = true
	}
	var reg []Info
	NewServer(nil, toolOptions(true, true), &reg)
	for _, info := range reg {
		props, _ := ojson.AsObj(info.Schema.Get("properties"))
		if has := props.Has("confirm"); has != asks[info.Name] {
			t.Errorf("%s: has a confirm argument: %v, tested in toolQuestions: %v", info.Name, has, asks[info.Name])
		}
		if info.Gate == Delete && asks[info.Name] == noQuestion[info.Name] {
			t.Errorf("%s: a delete tool either asks (Def.Confirm, toolQuestions) or is in noQuestion", info.Name)
		}
	}
}

// What the handler refuses is refused before the user is asked.
func TestRefusedBeforeAsking(t *testing.T) {
	env := networksEnv(t)
	s := connectAnswering(t, env.client, toolOptions(true, true), func(q string) *mcp.ElicitResult {
		t.Errorf("asked %q", q)
		return accept(true)
	})
	for _, c := range [][3]string{
		{"unifi_delete_site", `{"site_name":"default"}`, "default site cannot"},
		{"unifi_delete_site", `{"site_name":"nope"}`, "No site named nope"},
		{"unifi_forget_device", `{"mac":"nope"}`, "Invalid MAC address"},
		{"unifi_forget_clients", `{"macs":["nope"]}`, "Invalid MAC address"},
		{"unifi_delete_backup", `{"filename":"nope.unf"}`, "No backup named nope.unf"},
		{"unifi_delete_network", `{"id":"net-lan"}`, "built-in"},
		{"unifi_delete_network", `{"id":"net-wan"}`, "only LAN/VLAN"},
		{"unifi_delete_wlan", `{"id":"nope"}`, ""},
		{"unifi_delete_vpn", `{"id":"net-lan"}`, "not a VPN"},
		{"unifi_delete_radius_profile", `{"id":"rp-default"}`, "built-in RADIUS profile"},
		{"unifi_delete_radius_account", `{"id":"nope"}`, ""},
	} {
		res := callRaw(t, s, c[0], c[1])
		if !res.IsError {
			t.Errorf("%s %s: not refused", c[0], c[1])
		}
		contains(t, c[0], text(res), c[2])
	}
	if n := changes(env.mock); n != 0 {
		t.Errorf("%d changes sent", n)
	}
}

// A yes to one network doesn't delete it once it has become something else.
func TestAsksAgainWhenWlanChanges(t *testing.T) {
	env := confirmEnv(t)
	var asked []string
	s := connectAnswering(t, env.client, toolOptions(true, true), func(q string) *mcp.ElicitResult {
		if asked = append(asked, q); len(asked) == 1 {
			env.call("unifi_save_wlan", `{"id":"w1","name":"Office"}`)
			return accept(true)
		}
		return accept(false)
	})
	callWith(t, s, "unifi_delete_wlan", `{"id":"w1"}`)
	if len(asked) != 2 || !strings.Contains(asked[1], `"Office"`) || len(env.mock.Store("rest/wlanconf")) != 1 {
		t.Fatalf("asked %q, %d WLANs left", asked, len(env.mock.Store("rest/wlanconf")))
	}
}

// A dry run refuses what the real call would.
func TestDryRunRefusesUnknownTargets(t *testing.T) {
	env := confirmEnv(t)
	contains(t, "backup", env.callErr("unifi_delete_backup", `{"filename":"nope.unf","dry_run":true}`), "No backup named nope.unf")
	env.callErr("unifi_forget_device", `{"mac":"aa:bb:cc:00:00:09","dry_run":true}`)
}

func TestInstructionsExplainConfirming(t *testing.T) {
	for _, deletes := range []bool{false, true} {
		if got := strings.Contains(instructions(toolOptions(true, deletes)), "confirm: true"); got != deletes {
			t.Errorf("deletes %v: instructions explain confirm: %v", deletes, got)
		}
	}
}
