package tools

// Tests for the gaps closed after the release review of 0.10.6: permission
// switches, secrets in the audit log and answers that misled the caller.

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi/unifitest"
)

// changesSent are the requests that weren't GETs.
func changesSent(m *unifitest.Mock) []unifitest.Request {
	var out []unifitest.Request
	for _, r := range m.Requests() {
		if r.Method != "GET" {
			out = append(out, r)
		}
	}
	return out
}

// refused runs a call that must fail with want in its error, without sending a change.
func (e *testEnv) refused(tool, args, want string) {
	e.t.Helper()
	e.mock.ClearRequests()
	contains(e.t, tool+" "+args, e.callErr(tool, args), want)
	if sent := changesSent(e.mock); len(sent) != 0 {
		e.t.Errorf("%s %s sent %s %s", tool, args, sent[0].Method, sent[0].Path)
	}
}

func lacks(t *testing.T, what, s string, leaks ...string) {
	t.Helper()
	for _, l := range leaks {
		if strings.Contains(s, l) {
			t.Errorf("%s leaks %q: %s", what, l, s)
		}
	}
}

// ---------------------------------------------------------------- secrets

func TestSecretsNeverReachOutputOrAuditLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	env := auditEnv(t, path)
	env.mock.Seed("rest", "networkconf", `[{"_id":"v1","name":"Out","purpose":"vpn-client","vpn_type":"openvpn-client","openvpn_configuration":"client\nS_ovpn"}]`)
	env.mock.Seed("rest", "dynamicdns", `[{"_id":"d1","service":"custom","host_name":"h.example","server":"www.ddns.example/update?domains=%h&token=S_ddns"}]`)
	for _, c := range []struct{ tool, args string }{
		{"unifi_save_wlan", `{"id":"w1","passphrase":12345678}`},
		{"unifi_update_site_settings", `{"key":"mgmt","changes":{"x_password":87654321}}`},
		{"unifi_save_dynamic_dns", `{"service":"custom","hostname":"h.example","server":"www.ddns.example/update?domains=%h&token=S_ddns"}`},
		{"unifi_api_request", `{"method":"POST","path":"/api/s/default/rest/x","body":"{\"x_passphrase\":\"S_json\"}"}`},
		{"unifi_api_request", `{"method":"POST","path":"/api/s/default/rest/x","body":"x_passphrase=S_form"}`},
		{"unifi_api_request", `{"method":"POST","path":"/api/s/default/rest/x","body":["x_passphrase=S_list",{"x_passphrase":"S_item"}]}`},
		{"unifi_api_request", `{"method":"POST","path":"/api/s/default/rest/x","body":{"pass":"S_pass","apiKey":"S_api","webhook_url":"https://h.example/services/S_hook","x_secret":{"value":"S_nested"}}}`},
	} {
		callRaw(t, env.mcp, c.tool, c.args)
	}
	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(log), "\n"); n != 7 {
		t.Errorf("%d audit lines", n)
	}
	lacks(t, "audit log", string(log), "12345678", "87654321", "S_")

	o := noSecrets()
	o.AllowWrites, o.AllowDeletes = true, true
	env.mcp = connect(t, env.client, o)
	for _, c := range []struct{ tool, args, want string }{
		{"unifi_list_vpns", `{"raw":true}`, `"openvpn_configuration": "[redacted]"`},
		{"unifi_delete_vpn", `{"id":"v1","dry_run":true}`, `"openvpn_configuration": "[redacted]"`},
		{"unifi_list_dynamic_dns", `{}`, `domains=%h&token=[redacted]`},
		{"unifi_api_request", `{"path":"/api/s/default/rest/wlanconf/w1"}`, `"x_passphrase": "[redacted]"`},
	} {
		out := text(callRaw(t, env.mcp, c.tool, c.args))
		contains(t, c.tool, out, c.want)
		lacks(t, c.tool, out, "S_", "hunter22")
	}
}

func TestRawBodyMustBeAnObjectOrList(t *testing.T) {
	env := startMock(t, toolOptions(true, true))
	for _, body := range []string{`"{\"name\":\"S1\"}"`, `"S1"`, `5`, `true`} {
		args := `{"method":"POST","path":"/api/s/default/rest/wlanconf","body":` + body + `}`
		env.refused("unifi_api_request", args, "body must be a JSON object or list")
		lacks(t, "refusal", env.callErr("unifi_api_request", args), "S1")
	}
	env.call("unifi_api_request", `{"method":"PUT","path":"/api/s/default/rest/wlanconf/w1","body":{"name":"Office"}}`)
	eq(t, "object body", lastBody(env.mock, "PUT"), js(`{"name":"Office"}`))
}

// Some v2 endpoints take a list. It's checked and redacted like an object.
func TestRawListBodies(t *testing.T) {
	const batch = `{"method":"POST","path":"/v2/api/site/default/trafficrules/batch-delete","body":["id1"]}`
	opts := toolOptions(true, true)
	opts.AuditLog = filepath.Join(t.TempDir(), "audit.jsonl")
	env := startMock(t, opts)
	env.mock.On("POST", `^/v2/api/site/default/`, fixed(200, ojson.New()))
	env.call("unifi_api_request", batch)
	eq(t, "list body", lastBody(env.mock, "POST"), js(`["id1"]`))
	env.call("unifi_api_request", `{"method":"POST","path":"/v2/api/site/default/things","body":[{"name":"Office","x_passphrase":"S1"},"S1"]}`)
	log, err := os.ReadFile(opts.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, "audit log", string(log), "S1")
	if !strings.Contains(string(log), "Office") {
		t.Error("the log lost the ordinary field")
	}

	off := startMock(t, toolOptions(true, false))
	off.mock.On("GET", `^/api/s/default/get/setting`, fixed(unifitest.OK([]any{})))
	for _, args := range []string{
		batch,
		`{"method":"POST","path":"/api/s/default/cmd/sitemgr","body":[{"cmd":"add-site"}]}`,
		`{"method":"POST","path":"/api/s/default/cmd/sitemgr","body":[{"cmd":["delete-site"]}]}`,
		`{"method":"PUT","path":"/api/s/default/rest/setting","body":[{"key":"super_mgmt","autobackup_max_files":1}]}`,
	} {
		off.refused("unifi_api_request", args, "Delete access is disabled")
	}
}

// ---------------------------------------------------------------- permission switches

func TestRawCmdNeedsAReadableCommand(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("POST", `^/api/s/default/cmd/`, fixed(unifitest.OK([]any{})))
	for _, c := range []struct{ path, body string }{
		{"/api/s/default/cmd/sitemgr", `,"body":{"cmd":["delete-site"],"site":"x"}`},
		{"/api/s/default/cmd/sitemgr", `,"body":{"cmd":{"a":"delete-site"}}`},
		{"/api/s/default/cmd/sitemgr", `,"body":{"CMD":"add-site","cmd":["delete-site"]}`},
		{"/api/s/default/cmd/sitemgr", `,"body":{"CMD":"add-site"}`},
		{"/api/s/default/cmd/sitemgr", `,"body":"{\"cmd\":\"delete-site\"}"`},
		{"/api/s/default/cmd/sitemgr", `,"body":{"site":"x"}`},
		{"/api/s/default/cmd/sitemgr", ``},
		{"/api/s/default/cmd/othermgr", `,"body":{"cmd":7}`},
		{"/api/s/default/cmd", `,"body":{"cmd":"restart"}`},
		{"/api/s/default/cmd/devmgr/restart/x", ``},
	} {
		env.refused("unifi_api_request", `{"method":"POST","path":"`+c.path+`"`+c.body+`}`, "Delete access is disabled")
	}
	env.call("unifi_api_request", `{"method":"POST","path":"/api/s/default/cmd/devmgr","body":{"cmd":"restart","mac":"aa:bb:cc:00:00:01"}}`)
	env.call("unifi_api_request", `{"method":"POST","path":"/api/s/default/cmd/devmgr/restart"}`)

	del := startMock(t, toolOptions(true, true))
	del.mock.On("POST", `^/api/s/default/cmd/`, fixed(unifitest.OK([]any{})))
	del.call("unifi_api_request", `{"method":"POST","path":"/api/s/default/cmd/sitemgr","body":{"site":"x"}}`)
}

const superMgmt = `[{"_id":"s1","key":"super_mgmt","autobackup_enabled":true,"autobackup_max_files":30}]`

func TestKeepingFewerBackupsNeedsDeletes(t *testing.T) {
	const why = "UNIFI_ALLOW_DELETES=true"
	settings := func(changes string) string { return `{"key":"super_mgmt","changes":` + changes + `}` }
	raw := func(path, body string) string { return `{"method":"PUT","path":"` + path + `","body":` + body + `}` }
	const put = "/api/s/default/set/setting/super_mgmt/s1"
	start := func(deletes bool, seed string) *testEnv {
		env := startMock(t, toolOptions(true, deletes))
		env.mock.Seed("rest", "setting", seed).On("PUT", `set/setting/super_mgmt`, fixed(unifitest.OK([]any{})))
		return env
	}

	env := start(false, superMgmt)
	for _, v := range []string{`1`, `0`, `29`, `-1`, `"1"`, `null`, `"many"`} {
		env.refused("unifi_update_site_settings", settings(`{"autobackup_max_files":`+v+`}`), why)
		env.refused("unifi_api_request", raw(put, `{"autobackup_max_files":`+v+`}`), why)
	}
	env.refused("unifi_api_request", raw("/api/s/default/rest/setting/super_mgmt/s1", `{"data":[{"autobackup_max_files":1}]}`), why)
	env.refused("unifi_api_request", raw("/v2/api/settings", `{"autobackup_max_files":99}`), why)
	for _, v := range []string{`30`, `31`} {
		env.call("unifi_update_site_settings", settings(`{"autobackup_max_files":`+v+`}`))
		env.call("unifi_api_request", raw(put, `{"autobackup_max_files":`+v+`}`))
	}
	env.call("unifi_update_site_settings", settings(`{"autobackup_enabled":false}`))

	unknown := start(false, `[{"_id":"s1","key":"super_mgmt","autobackup_enabled":true}]`)
	unknown.refused("unifi_update_site_settings", settings(`{"autobackup_max_files":7}`), why)
	unknown.refused("unifi_api_request", raw(put, `{"autobackup_max_files":7}`), why)

	allowed := start(true, superMgmt)
	allowed.call("unifi_update_site_settings", settings(`{"autobackup_max_files":1}`))
	allowed.call("unifi_api_request", raw(put, `{"autobackup_max_files":1}`))
}

// ---------------------------------------------------------------- rule targets

const tabletTargets = `"target_devices":[{"type":"CLIENT","client_mac":"11:22:33:44:55:66"},{"type":"NETWORK","network_id":"n1"}]`

func TestRuleTargetsAreNeverWidenedByAccident(t *testing.T) {
	for _, c := range []struct{ tool, collection, create string }{
		{"unifi_save_traffic_rule", "trafficrules", `"action":"BLOCK","matching_target":"INTERNET"`},
		{"unifi_save_traffic_route", "trafficroutes", `"description":"x","network_id":"n9","matching_target":"DOMAIN","domains":["example.com"]`},
	} {
		seed := `[{"_id":"r1","description":"Tablet","enabled":true,"matching_target":"DOMAIN",` + tabletTargets + `}]`
		env := startMock(t, toolOptions(true, false))
		targets := func(args string) any {
			t.Helper()
			env.mock.Seed("v2", c.collection, seed).ClearRequests()
			env.call(c.tool, args)
			return get(changesSent(env.mock)[0].Body, "target_devices")
		}
		env.mock.Seed("v2", c.collection, seed)
		for _, lists := range []string{`"client_macs":[]`, `"network_ids":[]`, `"client_macs":[],"network_ids":[]`, `"all_clients":false,"client_macs":[]`} {
			env.refused(c.tool, `{`+c.create+`,`+lists+`}`, "all_clients")
			env.refused(c.tool, `{"id":"r1",`+lists+`}`, "all_clients")
		}
		eq(t, "clients only", targets(`{"id":"r1","client_macs":["11:22:33:44:55:77"]}`), js(`[{"type":"CLIENT","client_mac":"11:22:33:44:55:77"},{"type":"NETWORK","network_id":"n1"}]`))
		eq(t, "networks only", targets(`{"id":"r1","network_ids":["n2"]}`), js(`[{"type":"CLIENT","client_mac":"11:22:33:44:55:66"},{"type":"NETWORK","network_id":"n2"}]`))
		eq(t, "both", targets(`{"id":"r1","client_macs":["11:22:33:44:55:77"],"network_ids":["n2"]}`), js(`[{"type":"CLIENT","client_mac":"11:22:33:44:55:77"},{"type":"NETWORK","network_id":"n2"}]`))
		eq(t, "one kind emptied", targets(`{"id":"r1","client_macs":[],"network_ids":["n2"]}`), js(`[{"type":"NETWORK","network_id":"n2"}]`))
		eq(t, "all clients", targets(`{"id":"r1","all_clients":true,"client_macs":[]}`), js(`[{"type":"ALL_CLIENTS"}]`))
		eq(t, "untouched", targets(`{"id":"r1","description":"y"}`), js(`{`+tabletTargets+`}`).(*Obj).Get("target_devices"))
		seed = `[{"_id":"r1","matching_target":"DOMAIN","target_devices":[{"type":"ALL_CLIENTS"}]}]`
		eq(t, "narrowed from all clients", targets(`{"id":"r1","client_macs":["11:22:33:44:55:77"]}`), js(`[{"type":"CLIENT","client_mac":"11:22:33:44:55:77"}]`))
	}
}

func TestInternetRouteCheckSeesExtra(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.Seed("v2", "trafficroutes", `[]`)
	const base = `"description":"x","network_id":"n9"`
	env.refused("unifi_save_traffic_route", `{`+base+`,"matching_target":"DOMAIN","extra":{"matching_target":"INTERNET"}}`, "INTERNET traffic routes need explicit")
	env.refused("unifi_save_traffic_route", `{`+base+`,"matching_target":"INTERNET","network_ids":["n1"],"extra":{"target_devices":[{"type":"ALL_CLIENTS"}]}}`, "INTERNET traffic routes need explicit")
	env.refused("unifi_save_traffic_route", `{`+base+`,"matching_target":"INTERNET"}`, "INTERNET traffic routes need explicit")
	env.call("unifi_save_traffic_route", `{`+base+`,"matching_target":"INTERNET","extra":{"target_devices":[{"type":"NETWORK","network_id":"n1"}]}}`)
}

// ---------------------------------------------------------------- the right site

func TestSiteNamesResolveExactly(t *testing.T) {
	env := startMock(t, toolOptions(true, true))
	env.mock.On("GET", `^/api/self/sites$`, fixed(unifitest.OK(js(`[{"_id":"id-A","name":"aaa","desc":"branch"},{"_id":"id-B","name":"branch","desc":"Branch office"},{"_id":"id-C","name":"ccc","desc":"Dup"},{"_id":"id-D","name":"ddd","desc":"Dup"}]`))))
	move := func(site string) string {
		return `{"mac":"aa:bb:cc:00:00:01","target_site":"` + site + `","dry_run":true}`
	}
	for ref, id := range map[string]string{"branch": "id-B", "Branch office": "id-B", "id-A": "id-A"} {
		contains(t, ref, text(callRaw(t, env.mcp, "unifi_move_device", move(ref))), `"`+id+`"`)
	}
	env.refused("unifi_move_device", move("Dup"), "ccc")
	env.refused("unifi_move_device", move("Dup"), "ddd")

	zone := func(id string) any {
		return js(`{"data":[{"id":"` + id + `","name":"IoT","metadata":{"origin":"USER_DEFINED"}}]}`)
	}
	env.mock.Seed("v2", "firewall/zone", `[{"_id":"z1","name":"IoT","external_id":"zr"}]`).
		On("GET", `^/integration/v1/sites/WRONG/firewall/zones$`, fixed(200, zone("zw"))).
		On("GET", `^/integration/v1/sites/RIGHT/firewall/zones$`, fixed(200, zone("zr"))).
		On("GET", `^/integration/v1/sites$`, fixed(200, js(`{"data":[{"id":"WRONG","internalReference":"abc","name":"default"},{"id":"RIGHT","internalReference":"default","name":"Main"},{"id":"X1","internalReference":"x1","name":"Dup"},{"id":"X2","internalReference":"x2","name":"Dup"}]}`)))
	contains(t, "zone", text(callRaw(t, env.mcp, "unifi_delete_firewall_zone", `{"id":"z1","dry_run":true}`)), "/sites/RIGHT/")
	for ref, want := range map[string]string{"Main": "RIGHT", "RIGHT": "RIGHT", "abc": "WRONG"} {
		if id, err := integrationSiteID(t.Context(), env.client, ref); err != nil || id != want {
			t.Errorf("%s: %s %v", ref, id, err)
		}
	}
	if id, err := integrationSiteID(t.Context(), env.client, "Dup"); err == nil || !strings.Contains(err.Error(), "x1") || !strings.Contains(err.Error(), "x2") {
		t.Errorf("Dup: %s %v", id, err)
	}
}

// ---------------------------------------------------------------- half-finished changes

func TestVouchersAreReportedWhenTheirCodesCannotBeRead(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("POST", `cmd/hotspot$`, fixed(unifitest.OK(js(`[{"create_time":1700000000}]`)))).
		On("POST", `stat/voucher$`, fixed(500, js(`{"message":"boom"}`)))
	res := env.call("unifi_create_vouchers", `{"minutes":60,"count":5}`)
	eq(t, "created", get(res, "created"), 5.0)
	note := ojson.String(get(res, "note"))
	for _, want := range []string{"were created", "boom", "unifi_list_vouchers", "Don't create them again"} {
		contains(t, "note", note, want)
	}
}

func TestThreatManagementNamesTheStepThatWorked(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.Seed("rest", "setting", `[{"_id":"s1","key":"ips"},{"_id":"s2","key":"usg"}]`)
	msg := env.callErr("unifi_update_threat_management", `{"ips_mode":"disabled","dpi_enabled":true}`)
	contains(t, "first step", msg, "threat management (IPS) change was made")
	contains(t, "second step", msg, `Site setting "dpi" not found`)
	msg = env.callErr("unifi_update_threat_management", `{"dpi_enabled":true}`)
	if strings.Contains(msg, "was made") {
		t.Errorf("only one step: %s", msg)
	}
}

func TestACLReadBackSkipsOlderRules(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.Seed("v2", "acl-rules", `[{"_id":"OLD","name":"Block","action":"BLOCK","acl_index":1}]`)
	answer := func(added string) {
		env.mock.On("POST", `acl-rules$`, func(any, []string, url.Values) (int, any) {
			env.mock.Seed("v2", "acl-rules", `[{"_id":"OLD","name":"Block","action":"BLOCK","acl_index":1}`+added+`]`)
			return 200, ojson.Undefined
		})
	}
	answer("")
	res := env.call("unifi_save_acl_rule", `{"name":"Block","action":"ALLOW","network_id":"n"}`)
	eq(t, "not the older rule", get(res, "id"), ojson.Undefined)
	eq(t, "action", get(res, "action"), "ALLOW")
}

func TestACLReadBackFindsTheNewRule(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	const old = `{"_id":"OLD","name":"Block","action":"BLOCK","acl_index":1}`
	env.mock.Seed("v2", "acl-rules", `[`+old+`]`).On("POST", `acl-rules$`, func(any, []string, url.Values) (int, any) {
		env.mock.On("GET", `acl-rules$`, fixed(200, js(`[`+old+`,{"_id":"NEW","name":"Block","action":"ALLOW","acl_index":2}]`)))
		return 200, ojson.Undefined
	})
	eq(t, "id", get(env.call("unifi_save_acl_rule", `{"name":"Block","action":"ALLOW","network_id":"n"}`), "id"), "NEW")
}

// ---------------------------------------------------------------- events and alarms

func TestEventsSayWhatCouldNotBeRead(t *testing.T) {
	boom := fixed(500, js(`{"message":"boom"}`))
	gone := fixed(404, js(`{"message":"gone"}`))
	entry := fixed(200, js(`{"data":[{"id":"e1","key":"DEVICE_X","timestamp":1700000000000}],"total_element_count":1}`))
	start := func(legacy, device, client unifitest.Handler) *testEnv {
		env := startMock(t, toolOptions(false, false))
		env.mock.On("POST", `stat/event$`, legacy).On("POST", `system-log/device-alert$`, device).On("POST", `system-log/client-alert$`, client)
		return env
	}
	empty := fixed(unifitest.OK([]any{}))

	contains(t, "empty classic log", start(empty, boom, boom).callErr("unifi_list_events", `{}`), "boom")
	msg := start(gone, boom, boom).callErr("unifi_list_events", `{}`)
	contains(t, "classic error", msg, "stat/event")
	contains(t, "v2 error", msg, "system-log/client-alert")
	start(gone, gone, gone).callErr("unifi_list_events", `{}`)

	// An older version without the v2 log whose classic log is simply empty.
	old := start(empty, gone, gone).call("unifi_list_events", `{}`)
	eq(t, "old version", get(old, "total"), 0.0)

	part := start(empty, entry, boom).call("unifi_list_events", `{}`)
	eq(t, "partial", get(part, "total"), 1.0)
	contains(t, "partial note", ojson.String(get(part, "note")), "client-alert")
	eq(t, "no note", get(start(empty, entry, entry).call("unifi_list_events", `{}`), "note"), ojson.Undefined)
}

func TestEventsSayWhenThereMayBeMore(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	events := func(have int) unifitest.Handler {
		return func(b any, _ []string, _ url.Values) (int, any) {
			n, ok := ojson.Num(ojson.Coalesce(ojson.Get(b, "_limit"), ojson.Get(b, "pageSize")))
			if !ok {
				t.Error("no limit sent")
			}
			out := []any{}
			for i := 0; i < int(n) && i < have; i++ {
				out = append(out, ojson.New("key", "k", "time", 1.7e12, "timestamp", 1.7e12))
			}
			return unifitest.OK(out)
		}
	}
	env.mock.On("POST", `stat/event$`, events(250))
	res := env.call("unifi_list_events", `{}`)
	eq(t, "returned", get(res, "returned"), 100.0)
	contains(t, "classic note", ojson.String(get(res, "note")), "may be more")
	eq(t, "all read", get(env.call("unifi_list_events", `{"limit":300}`), "note"), ojson.Undefined)

	// Handlers are matched in order, so each case gets its own controller.
	env = startMock(t, toolOptions(false, false))
	env.mock.On("POST", `stat/event$`, events(0)).On("POST", `system-log/`, events(250))
	contains(t, "v2 note", ojson.String(get(env.call("unifi_list_events", `{}`), "note")), "may be more")
	// The server's own page cap shows in its total.
	env = startMock(t, toolOptions(false, false))
	env.mock.On("POST", `stat/event$`, events(0)).On("POST", `system-log/`, fixed(200, js(`{"data":[{"key":"k","timestamp":1700000000000}],"total_element_count":40}`)))
	contains(t, "v2 total", ojson.String(get(env.call("unifi_list_events", `{}`), "note")), "may be more")
}

func TestArchiveAlarmsRefusesAnEmptyID(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("POST", `cmd/evtmgr$`, fixed(unifitest.OK([]any{})))
	env.refused("unifi_archive_alarms", `{"id":""}`, "id is empty")
	env.call("unifi_archive_alarms", `{}`)
	eq(t, "all", lastTo(env.mock, "/api/s/default/cmd/evtmgr").Body, js(`{"cmd":"archive-all-alarms"}`))
}

// ---------------------------------------------------------------- dry runs of deletes check the object

func TestDryRunDeletesCheckTheObject(t *testing.T) {
	env := startMock(t, toolOptions(true, true))
	env.mock.Seed("rest", "hotspotop", `[{"_id":"o1","name":"desk"}]`).
		Seed("rest", "networkconf", `[{"_id":"wan","name":"WAN","purpose":"wan"},{"_id":"lan","name":"LAN","purpose":"corporate"},{"_id":"def","name":"Default","purpose":"corporate","attr_no_delete":true}]`).
		Seed("rest", "radiusprofile", `[{"_id":"rd","name":"Default","attr_no_delete":true}]`)
	for _, c := range []struct{ tool, id, want string }{
		{"unifi_delete_hotspot_operator", "nope", "nope"},
		{"unifi_delete_network", "def", "Default"},
		{"unifi_delete_network", "wan", "WAN"},
		{"unifi_delete_vpn", "lan", "LAN"},
		{"unifi_delete_radius_profile", "rd", "Default"},
	} {
		env.refused(c.tool, `{"id":"`+c.id+`","dry_run":true}`, c.want)
	}
	env.call("unifi_delete_hotspot_operator", `{"id":"o1","dry_run":true}`)
	env.call("unifi_delete_network", `{"id":"lan","dry_run":true}`)
}

// ---------------------------------------------------------------- after the independent review

// Results hide secrets, so saving one back would replace the real value.
func TestRedactedValuesAreNotSaved(t *testing.T) {
	env := startMock(t, toolOptions(true, true))
	env.mock.Seed("rest", "setting", `[{"_id":"s1","key":"mgmt"}]`)
	for _, c := range []struct{ tool, args string }{
		{"unifi_save_dynamic_dns", `{"id":"d1","server":"www.ddns.example/update?domains=%h&token=[redacted]"}`},
		{"unifi_update_site_settings", `{"key":"mgmt","changes":{"x_list":["[redacted]"]}}`},
		{"unifi_update_site_settings", `{"key":"mgmt","changes":{"x_password":"[redacted]"},"dry_run":true}`},
		{"unifi_api_request", `{"method":"PUT","path":"/api/s/default/rest/wlanconf/w1","body":{"x_passphrase":"[redacted]"}}`},
	} {
		env.refused(c.tool, c.args, "[redacted]")
	}
}

func TestEditableSettingsStayReadable(t *testing.T) {
	env := startMock(t, toolOptions(true, true))
	env.mock.Seed("rest", "setting", `[{"_id":"s1","key":"mgmt","x_ssh_keys":[{"name":"laptop","type":"ssh-ed25519","key":"AAAAC3NzaC1lZDI1NTE5AAAAIfakefakefakefake=="}],"x_ssh_password":"S_ssh"}]`)
	out := text(callRaw(t, env.mcp, "unifi_get_site_settings", `{"key":"mgmt"}`))
	contains(t, "public SSH keys", out, "AAAAC3NzaC1lZDI1NTE5AAAAIfakefakefakefake==")
	lacks(t, "settings", out, "S_ssh")
}

func TestTargetsMustBeNamed(t *testing.T) {
	const everyone = `[{"_id":"r1","description":"All","matching_target":"DOMAIN","target_devices":[{"type":"ALL_CLIENTS"}]}]`
	for _, c := range []struct{ tool, collection, create string }{
		{"unifi_save_traffic_rule", "trafficrules", `"action":"BLOCK","matching_target":"INTERNET"`},
		{"unifi_save_traffic_route", "trafficroutes", `"description":"x","network_id":"n9","matching_target":"DOMAIN","domains":["example.com"]`},
	} {
		env := startMock(t, toolOptions(true, false))
		env.mock.Seed("v2", c.collection, everyone)
		for _, targets := range []string{
			`"all_clients":false`, `"network_ids":[""]`, `"network_ids":["n1"," "]`,
			`"extra":{"target_devices":[]}`, `"extra":{"target_devices":null}`, `"extra":{"target_devices":[{"type":"NETWORK"}]}`,
			`"extra":{"target_devices":[{"type":"CLIENT","client_mac":""}]}`, `"extra":{"target_devices":["x"]}`,
			`"client_macs":["11:22:33:44:55:66"],"extra":{"target_devices":[]}`,
		} {
			env.refused(c.tool, `{`+c.create+`,`+targets+`}`, "client")
			env.refused(c.tool, `{"id":"r1",`+targets+`}`, "client")
		}
		// Not all clients is already true of this rule, so other changes go ahead.
		env.mock.Seed("v2", c.collection, `[{"_id":"r1","matching_target":"DOMAIN",`+tabletTargets+`}]`).ClearRequests()
		env.call(c.tool, `{"id":"r1","all_clients":false,"enabled":false}`)
		eq(t, "targets kept", get(changesSent(env.mock)[0].Body, "target_devices"), get(js(`{`+tabletTargets+`}`), "target_devices"))
		env.call(c.tool, `{"id":"r1","all_clients":false,"extra":{`+tabletTargets+`}}`)
		env.mock.Seed("v2", c.collection, everyone)
		env.call(c.tool, `{"id":"r1","all_clients":false,"extra":{`+tabletTargets+`}}`)
		// A rule whose targets this version doesn't know can still be renamed.
		env.mock.Seed("v2", c.collection, `[{"_id":"r1","matching_target":"DOMAIN","target_devices":[]}]`)
		env.call(c.tool, `{"id":"r1","description":"new name"}`)
	}
}

func TestInternetRouteWithEveryoneAmongTheTargets(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	const mixed = `"target_devices":[{"type":"NETWORK","network_id":"n1"},{"type":"ALL_CLIENTS"}]`
	env.refused("unifi_save_traffic_route", `{"description":"x","network_id":"n9","matching_target":"INTERNET","extra":{`+mixed+`}}`, "explicit client_macs")
	// A route that was already like that can still be changed.
	for _, targets := range []string{mixed, `"target_devices":[{"type":"ALL_CLIENTS"}]`} {
		env.mock.Seed("v2", "trafficroutes", `[{"_id":"r1","matching_target":"INTERNET",`+targets+`}]`)
		env.call("unifi_save_traffic_route", `{"id":"r1","enabled":false}`)
	}
}

func TestControllerErrorsAreRedacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	env := auditEnv(t, path)
	var status int
	var answer string
	env.mock.On("PUT", `rest/wlanconf/w1$`, func(any, []string, url.Values) (int, any) { return status, js(answer) })
	for _, answer = range []string{
		`{"meta":{"rc":"error"},"x_passphrase":"S_echo"}`,
		`{"meta":{"rc":"error","msg":"bad server ddns.example/u?token=S_echo"}}`,
		`{"message":"rejected {\"x_passphrase\":\"S_echo\"}"}`,
		`{"pad":"` + strings.Repeat("a", 255) + `","x_passphrase":"S_echo` + strings.Repeat("b", 100) + `"}`,
	} {
		for _, status = range []int{400, 200} {
			lacks(t, answer, text(callRaw(t, env.mcp, "unifi_save_wlan", `{"id":"w1","name":"Office"}`)), "S_echo")
		}
	}
	// A refused call names its arguments, and those can hold secrets too.
	env.mock.Seed("rest", "setting", `[]`)
	callRaw(t, env.mcp, "unifi_update_site_settings", `{"key":"https://sam:S_echo@h.example/","changes":{"a":1}}`)
	log, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, "audit log", string(log), "@h.example/\\\" not found")
	lacks(t, "audit log", string(log), "S_echo")
}

func TestRawCommandsInOddPlaces(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("POST", `/cmd/`, fixed(unifitest.OK([]any{})))
	for _, rest := range []string{
		`"path":"/api/s/default/cmd/devmgr/restart","body":[{"cmd":["delete-x"]}]`,
		`"path":"/api/s/default/cmd/devmgr/restart","body":{"Cmd":["delete-x"]}`,
		`"path":"/api/s/default/cmd/devmgr","body":{"cmd":"restart","Cmd":["delete-x"]}`,
		`"path":"/api/s/default/cmd/devmgr","query":{"cmd":"delete-site"},"body":{"cmd":"restart"}`,
		`"path":"/api/s/default/cmd/devmgr/restart","query":{"CMD":"restart"}`,
		`"path":"/api/cmd/sitemgr","body":{"cmd":["delete-site"]}`,
		`"path":"/api/cmd/sitemgr","body":{"cmd":"add-site"}`,
	} {
		env.refused("unifi_api_request", `{"method":"POST",`+rest+`}`, "Delete access is disabled")
	}
	env.call("unifi_api_request", `{"method":"POST","path":"/api/s/default/cmd/devmgr/restart","body":{"mac":"aa:bb:cc:00:00:01"}}`)
}

func TestRawBackupLimitDetails(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.Seed("rest", "setting", superMgmt)
	env.refused("unifi_api_request", `{"method":"PUT","path":"/api/s/default/set/setting/super_mgmt","body":{"Autobackup_Max_Files":1}}`, "autobackup_max_files")
	// The limit is compared with the one of the site in the path, not the default site's.
	env.mock.On("GET", `^/api/s/branch/`, fixed(unifitest.OK(js(`[{"_id":"s2","key":"super_mgmt","autobackup_max_files":5}]`)))).
		On("PUT", `^/api/s/branch/`, fixed(unifitest.OK([]any{})))
	put := func(n string) string {
		return `{"method":"PUT","path":"/api/s/branch/set/setting/super_mgmt","body":{"autobackup_max_files":` + n + `}}`
	}
	env.call("unifi_api_request", put("6"))
	env.refused("unifi_api_request", put("4"), "current 5")
}

func TestVouchersWithNothingToReadBack(t *testing.T) {
	env := startMock(t, toolOptions(true, false))
	env.mock.On("POST", `cmd/hotspot$`, fixed(unifitest.OK(js(`[{"create_time":1700000000}]`)))).
		On("POST", `stat/voucher$`, fixed(unifitest.OK([]any{})))
	contains(t, "note", ojson.String(get(env.call("unifi_create_vouchers", `{"minutes":60,"count":5}`), "note")), "couldn't be read back")
}

func TestEventsOneLogMissingAndOneFailing(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	env.mock.On("POST", `stat/event$`, fixed(unifitest.OK([]any{}))).
		On("POST", `system-log/device-alert$`, fixed(404, js(`{"message":"gone"}`))).
		On("POST", `system-log/client-alert$`, fixed(500, js(`{"message":"boom"}`)))
	contains(t, "error", env.callErr("unifi_list_events", `{}`), "boom")
}
