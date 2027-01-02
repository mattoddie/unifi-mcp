package tools

import (
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/config"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
	"github.com/mattoddie/unifi-mcp/internal/unifi/unifitest"
)

const updateDevices = `[
	{"type":"udm","name":"Console","mac":"00:00:5e:00:53:01","version":"6.1.11.1","upgradable":false},
	{"type":"uap","name":"AP","mac":"00:00:5e:00:53:02","version":"8.0.0","upgradable":false},
	{"type":"usw","name":"Switch","mac":"00:00:5e:00:53:03","version":"7.0.0","upgradable":true,"upgrade_to_firmware":"7.1.0"}]`

func updatesEnv(t *testing.T) *testEnv {
	env := startMock(t, toolOptions(false, false))
	env.mock.
		On("GET", `^/api/s/default/stat/device$`, fixed(unifitest.OK(js(updateDevices)))).
		On("GET", `^/api/s/default/stat/sysinfo$`, fixed(unifitest.OK(js(`[{"version":"11.1.65","update_available":false,"update_downloaded":false}]`)))).
		On("GET", `^/api/s/default/stat/fwupdate/latest-version$`, fixed(404, js(`{"meta":{"rc":"error","msg":"api.err.NotFound"}}`)))
	return env
}

// The case in issue #123: both updates are waiting and the Network application knows of neither.
func TestCheckUpdatesReadsTheConsole(t *testing.T) {
	env := updatesEnv(t)
	env.mock.
		OnConsole("/api/info", fixed(200, js(`{"hardware":{"firmwareVersion":"6.1.11"},"latestUpdate":{"version":"v6.1.14"},"releaseChannel":"release","secret":"x"}`))).
		OnConsole("/api/controllers", fixed(200, js(`[
			{"name":"network","isInstalled":true,"version":"11.1.65","updateAvailable":"11.1.69","releaseChannel":"release"},
			{"name":"innerspace","isInstalled":true,"version":"1.4.3","updateAvailable":null},
			{"name":"talk","isInstalled":true,"version":"2.0.0"},
			{"name":"protect","isInstalled":false,"version":null,"info":{"cameras":[{"name":"Front door"}]}}]`)))
	eq(t, "result", env.call("unifi_check_updates", nil), js(`{
		"unifi_os":{"status":"update_available","installed":"6.1.11","release_channel":"release","available":"v6.1.14"},
		"network_application":{"status":"update_available","installed":"11.1.65","release_channel":"release","available":"11.1.69"},
		"other_applications":[
			{"name":"innerspace","status":"up_to_date","installed":"1.4.3"},
			{"name":"talk","status":"unknown","installed":"2.0.0","reason":"The console didn't say whether an update is waiting. Check the console's own settings, under Control Plane > Updates."}],
		"devices_with_updates":[{"name":"Switch","mac":"00:00:5e:00:53:03","current":"7.0.0","available":"7.1.0"}],
		"devices_up_to_date":1}`))
	for _, r := range env.mock.Requests() {
		if r.Method != "GET" {
			t.Errorf("unifi_check_updates should only read, sent %s %s", r.Method, r.Path)
		}
	}
}

func TestCheckUpdatesUpToDate(t *testing.T) {
	env := updatesEnv(t)
	env.mock.
		OnConsole("/api/info", fixed(200, js(`{"hardware":{"firmwareVersion":"6.1.14"},"latestUpdate":null}`))).
		OnConsole("/api/controllers", fixed(200, js(`[{"name":"network","isInstalled":true,"version":"11.1.69","updateAvailable":null}]`)))
	res := env.call("unifi_check_updates", nil)
	eq(t, "os", get(res, "unifi_os", "status"), "up_to_date")
	eq(t, "network", get(res, "network_application", "status"), "up_to_date")
}

// A failed check must never read as "no updates".
func TestCheckUpdatesUnknown(t *testing.T) {
	for name, set := range map[string]func(*unifitest.Mock){
		"refused": func(m *unifitest.Mock) {
			m.OnConsole("/api/info", fixed(403, js(`{"error":"forbidden"}`))).OnConsole("/api/controllers", fixed(401, js(`{"error":"unauthorized"}`)))
		},
		"missing": func(*unifitest.Mock) {},
		"other shape": func(m *unifitest.Mock) {
			m.OnConsole("/api/info", fixed(200, js(`{"latestUpdate":{}}`))).OnConsole("/api/controllers", fixed(200, js(`{}`)))
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := updatesEnv(t)
			set(env.mock)
			res := env.call("unifi_check_updates", nil)
			for _, k := range []string{"unifi_os", "network_application"} {
				eq(t, k, get(res, k, "status"), "unknown")
				if get(res, k, "reason") == nil {
					t.Errorf("%s has no reason", k)
				}
			}
			eq(t, "devices", get(res, "devices_up_to_date"), 1.0)
		})
	}
}

func TestCheckUpdatesBeforeNetwork11(t *testing.T) {
	for answer, want := range map[string]string{
		`[{"version":"10.6.109","update_available":true}]`:  "update_available",
		`[{"version":"10.6.100","update_available":false}]`: "unknown",
	} {
		env := startMock(t, toolOptions(false, false))
		env.mock.On("GET", `^/api/s/default/stat/fwupdate/latest-version$`, fixed(unifitest.OK(js(answer))))
		eq(t, answer, get(env.call("unifi_check_updates", nil), "network_application", "status"), want)
	}
}

func TestCheckUpdatesLegacy(t *testing.T) {
	m := unifitest.New(unifitest.Options{Mode: "legacy"})
	t.Cleanup(m.Close)
	m.On("GET", `^/api/s/default/stat/fwupdate/latest-version$`, fixed(unifitest.OK(js(`[{"version":"10.6.109","update_available":false}]`))))
	cfg, err := config.Load(config.MapEnv(map[string]string{"UNIFI_URL": m.URL, "UNIFI_USERNAME": "admin", "UNIFI_PASSWORD": "secret"}))
	if err != nil {
		t.Fatal(err)
	}
	client, err := unifi.New(cfg.Unifi)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	env := &testEnv{t: t, mock: m, client: client, mcp: connect(t, client, toolOptions(false, false))}
	res := env.call("unifi_check_updates", nil)
	eq(t, "network", get(res, "network_application"), js(`{"status":"up_to_date","installed":"10.6.109"}`))
	eq(t, "console requests", len(m.RequestsTo("/api/info"))+len(m.RequestsTo("/api/controllers")), 0)
	if _, err := client.ConsoleGet(t.Context(), unifi.ConsoleInfo); err == nil {
		t.Error("ConsoleGet should refuse a legacy controller")
	}
}

func TestUpdateFlagsOnTheConsole(t *testing.T) {
	env := updatesEnv(t)
	eq(t, "system info", env.call("unifi_get_system_info", nil), js(`{"version":"11.1.65"}`))
	devices := get(env.call("unifi_get_firmware_status", nil), "devices")
	contains(t, "console note", get(devices, 0, "note").(string), "unifi_check_updates")
	if n, ok := get(devices, 1, "note").(string); ok {
		t.Errorf("unexpected note on an access point: %s", n)
	}
}

func TestConsoleGetOnlyReadsKnownPaths(t *testing.T) {
	env := updatesEnv(t)
	for _, p := range []string{"/api/system", "/api/controllers/", "/api/firmware/update", "/api/info/../system"} {
		if _, err := env.client.ConsoleGet(t.Context(), p); err == nil {
			t.Errorf("ConsoleGet(%s) should be refused", p)
		}
	}
	if n := len(env.mock.Requests()); n != 0 {
		t.Errorf("sent %d requests", n)
	}
}

func TestSameVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"6.1.14", "v6.1.14", true}, {"6.1.14", "6.1.14.37529", true}, {"6.1.1", "6.1.14", false}, {"", "6.1.14", false}} {
		if got := sameVersion(c.a, c.b); got != c.want {
			t.Errorf("sameVersion(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
