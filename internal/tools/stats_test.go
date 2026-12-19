package tools

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi/unifitest"
)

// onStats makes the mock a Network 11 controller (or, with source "", one
// without the statistics engine): the engine probe, the site's engine ID and
// the site's time zone.
func onStats(env *testEnv, source string) {
	if source == "" {
		env.mock.On("GET", `^/v2/api/stats/source$`, fixed(404, js(`{"error":"not found"}`)))
	} else {
		env.mock.On("GET", `^/v2/api/stats/source$`, fixed(200, source))
	}
	env.mock.On("GET", `^/api/s/default/self$`, fixed(unifitest.OK(js(`[{"site_id":"site-uuid-1","site_name":"default"}]`)))).
		On("GET", `^/api/s/default/stat/sysinfo$`, fixed(unifitest.OK(js(`[{"timezone":"Europe/London"}]`))))
}

// requestsTo counts the requests whose path (after /proxy/network, without the query) is path.
func requestsTo(env *testEnv, path string) []unifitest.Request {
	var out []unifitest.Request
	for _, r := range env.mock.Requests() {
		p := strings.TrimPrefix(r.Path, "/proxy/network")
		if i := strings.IndexByte(p, '?'); i >= 0 {
			p = p[:i]
		}
		if p == path {
			out = append(out, r)
		}
	}
	return out
}

func TestStatsSourceModernCached(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "MODERN")
	e := newStatsEngine()
	for range 2 {
		src, err := e.source(context.Background(), env.client)
		if err != nil || src != statsModern {
			t.Fatalf("source = %q, %v", src, err)
		}
	}
	if n := len(requestsTo(env, "/v2/api/stats/source")); n != 1 {
		t.Errorf("probed %d times, want 1", n)
	}
}

func TestStatsSourceLegacyOn404(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "")
	e := newStatsEngine()
	for range 2 {
		if src, err := e.source(context.Background(), env.client); err != nil || src != statsLegacy {
			t.Fatalf("source = %q, %v", src, err)
		}
	}
	if n := len(requestsTo(env, "/v2/api/stats/source")); n != 1 {
		t.Errorf("probed %d times, want 1", n)
	}
}

func TestStatsSource403(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	env.mock.On("GET", `^/v2/api/stats/source$`, fixed(403, js(`{"error":"forbidden"}`)))
	e := newStatsEngine()
	for range 2 {
		_, err := e.source(context.Background(), env.client)
		if err == nil {
			t.Fatal("expected an error")
		}
		contains(t, "403", err.Error(), "Full Admin")
	}
	if n := len(requestsTo(env, "/v2/api/stats/source")); n != 2 {
		t.Errorf("probed %d times, want 2 (a refusal isn't cached)", n)
	}
}

func TestStatsSourceOtherError(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	env.mock.On("GET", `^/v2/api/stats/source$`, fixed(500, js(`{"error":"boom"}`)))
	e := newStatsEngine()
	for range 2 {
		if src, err := e.source(context.Background(), env.client); err != nil || src != statsUnknown {
			t.Fatalf("source = %q, %v", src, err)
		}
	}
	if n := len(requestsTo(env, "/v2/api/stats/source")); n != 2 {
		t.Errorf("probed %d times, want 2 (a failure isn't cached)", n)
	}
}

func TestStatsSiteIDFiltersRows(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "MODERN")
	env.mock.On("GET", `^/v2/api/stats/recent/series$`, fixed(200, js(`[
	 {"siteId":"site-uuid-1","series":[{"timestamp":1,"rxBytes":1}]},
	 {"siteId":"site-uuid-2","series":[{"timestamp":1,"rxBytes":2}]}]`)))
	rows, err := newStatsEngine().series(context.Background(), env.client, "default", "wanBySite", 0, 3600000, "", "")
	if err != nil {
		t.Fatal(err)
	}
	eq(t, "rows", rows, js(`[{"siteId":"site-uuid-1","series":[{"timestamp":1,"rxBytes":1}]}]`))
}

func TestStatsSiteIDMissing(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	env.mock.On("GET", `^/api/s/default/self$`, fixed(unifitest.OK(js(`[{}]`)))).
		On("GET", `^/v2/api/stats/recent/series$`, fixed(200, js(`[{"siteId":"site-uuid-1","series":[]}]`)))
	_, err := newStatsEngine().series(context.Background(), env.client, "default", "wanBySite", 0, 3600000, "", "")
	if err == nil {
		t.Fatal("expected an error")
	}
	contains(t, "error", err.Error(), "no site_id")
}

func TestStatsSeriesQuery(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "MODERN")
	env.mock.On("GET", `^/v2/api/stats/recent/series$`, fixed(200, js(`[]`)))
	_, err := newStatsEngine().series(context.Background(), env.client, "default", "activityBySiteByClient",
		1797600000000, 1797600000000+24*3600000, "clientId.eq('00:00:5e:00:53:10')", "values(rxBytes,txBytes)")
	if err != nil {
		t.Fatal(err)
	}
	reqs := requestsTo(env, "/v2/api/stats/recent/series")
	if len(reqs) != 1 {
		t.Fatalf("%d series requests", len(reqs))
	}
	q, _ := url.ParseQuery(reqs[0].Path[strings.IndexByte(reqs[0].Path, '?')+1:])
	eq(t, "query", ojson.New("schema", q.Get("schema"), "period", q.Get("period"), "end", q.Get("end"), "projection", q.Get("projection"), "filter", q.Get("filter")),
		js(`{"schema":"activityBySiteByClient","period":"DAY","end":"1797686400000","projection":"values(rxBytes,txBytes)","filter":"clientId.eq('00:00:5e:00:53:10')"}`))
}

func TestStatsLocation(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "MODERN")
	e := newStatsEngine()
	if loc := e.location(context.Background(), env.client, "default"); loc.String() != "Europe/London" {
		t.Errorf("location = %v", loc)
	}
	env2 := startMock(t, toolOptions(false, false))
	env2.mock.On("GET", `^/api/s/default/stat/sysinfo$`, fixed(unifitest.OK(js(`[{"timezone":"Not/AZone"}]`))))
	if loc := newStatsEngine().location(context.Background(), env2.client, "default"); loc.String() != "UTC" {
		t.Errorf("unknown zone = %v, want UTC", loc)
	}
}

// onSeries serves each schema's rows from fixtures and records the queries.
func onSeries(env *testEnv, fixtures map[string]string) *[]url.Values {
	var seen []url.Values
	env.mock.On("GET", `^/v2/api/stats/recent/series$`, func(_ any, _ []string, q url.Values) (int, any) {
		seen = append(seen, q)
		f, ok := fixtures[q.Get("schema")]
		if !ok {
			return 200, js(`[]`)
		}
		return 200, js(f)
	})
	return &seen
}

func fixClock(t *testing.T, at float64) {
	old := nowMs
	nowMs = func() float64 { return at }
	t.Cleanup(func() { nowMs = old })
}

const reportNow = 1797710000000 // 2026-12-19T19:53:20Z

func modernEnv(t *testing.T) *testEnv {
	fixClock(t, reportNow)
	env := startMock(t, toolOptions(false, false))
	onStats(env, "MODERN")
	return env
}

func TestTrafficReportModernSite(t *testing.T) {
	env := modernEnv(t)
	onSeries(env, map[string]string{
		"wanBySite": `[{"siteId":"site-uuid-1","series":[
		 {"timestamp":1797706800000,"duration":300000,"rxBytes":1000.4,"txBytes":100.4,"avgLatencyMs":7,"avgAvailabilityPct":100},
		 {"timestamp":1797707100000,"duration":300000,"rxBytes":2000.4,"txBytes":200.4,"avgLatencyMs":9,"avgAvailabilityPct":99}]},
		 {"siteId":"site-uuid-2","series":[{"timestamp":1797706800000,"duration":300000,"rxBytes":5e9,"txBytes":5e9}]}]`,
		"clientCountBySite": `[{"siteId":"site-uuid-1","series":[
		 {"timestamp":1797706800000,"duration":3600000,"distinctClientCount":47,"distinctUserClientCount":45}]}]`,
	})
	res := env.call("unifi_get_traffic_report", `{"scope":"site","interval":"hourly","hours":1}`)
	eq(t, "source", get(res, "source"), "Network 11 statistics engine")
	eq(t, "rows", get(res, "rows"), js(`[{"time":"2026-12-19T19:00:00.000Z","wan-rx_bytes":3001,"wan-tx_bytes":301,"latency_ms":8,"availability_pct":99.5,
	 "num_sta":47,"num_user":45,"rx_bytes":3001,"tx_bytes":301,"bytes":3302}]`))
}

func TestTrafficReportOtherSiteRowsDropped(t *testing.T) {
	env := modernEnv(t)
	onSeries(env, map[string]string{"wanBySite": `[{"siteId":"site-uuid-2","series":[{"timestamp":1797706800000,"duration":300000,"rxBytes":5}]}]`})
	eq(t, "rows", get(env.call("unifi_get_traffic_report", `{"scope":"site","hours":1}`), "rows"), js(`[]`))
}

func TestTrafficReportModernEmpty(t *testing.T) {
	env := modernEnv(t)
	onSeries(env, map[string]string{"wanBySite": `[{"siteId":"site-uuid-1","series":[]}]`})
	res := env.call("unifi_get_traffic_report", `{"scope":"site","hours":1}`)
	eq(t, "source", get(res, "source"), "Network 11 statistics engine")
	eq(t, "rows", get(res, "rows"), js(`[]`))
}

func TestTrafficReportModernGateway(t *testing.T) {
	env := modernEnv(t)
	env.mock.On("GET", `^/api/s/default/stat/device$`, fixed(unifitest.OK(js(`[{"type":"uap","mac":"00:00:5e:00:53:02"},{"type":"udm","mac":"00:00:5e:00:53:01"}]`))))
	seen := onSeries(env, map[string]string{
		"systemBySiteByDevice": `[{"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:01","series":[
		 {"timestamp":1797706800000,"duration":300000,"avgCpuUtilizationPct":10,"avgMemoryUtilizationPct":60,"avgTemperatureC":50.123}]}]`,
		"wanBySiteByDevice": `[{"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:01","series":[
		 {"timestamp":1797706800000,"duration":300000,"rxBytes":10,"txBytes":1}]}]`,
	})
	res := env.call("unifi_get_traffic_report", `{"scope":"gw","hours":1}`)
	eq(t, "rows", get(res, "rows"), js(`[{"time":"2026-12-19T19:00:00.000Z","gw":"00:00:5e:00:53:01","wan-rx_bytes":10,"wan-tx_bytes":1,"cpu":10,"mem":60,"temperature_c":50.12}]`))
	for _, q := range *seen {
		eq(t, "filter "+q.Get("schema"), q.Get("filter"), "deviceMac.eq('00:00:5e:00:53:01')")
	}
}

func TestTrafficReportModernAPAll(t *testing.T) {
	env := modernEnv(t)
	seen := onSeries(env, map[string]string{"wirelessBySiteByDevice": `[
	 {"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:02","series":[{"timestamp":1797706800000,"duration":300000,"distinctClientCount":3,
	  "byRadioBand":[{"radioBand":"na","distinctClientCount":2}]}]},
	 {"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:03","series":[{"timestamp":1797706800000,"duration":300000,"distinctClientCount":5}]}]`})
	res := env.call("unifi_get_traffic_report", `{"scope":"ap","hours":1}`)
	eq(t, "rows", get(res, "rows"), js(`[
	 {"time":"2026-12-19T19:00:00.000Z","ap":"00:00:5e:00:53:02","num_sta":3,"na-num_sta":2},
	 {"time":"2026-12-19T19:00:00.000Z","ap":"00:00:5e:00:53:03","num_sta":5}]`))
	eq(t, "no filter", (*seen)[0].Get("filter"), "")
}

func TestTrafficReportUserMacNormalised(t *testing.T) {
	env := modernEnv(t)
	seen := onSeries(env, map[string]string{"activityBySiteByClient": `[{"siteId":"site-uuid-1","clientId":"00:00:5e:00:53:10","series":[
	 {"timestamp":1797706800000,"duration":300000,"rxBytes":900.2,"txBytes":100.2,"avgSignalDbm":-60}]}]`})
	res := env.call("unifi_get_traffic_report", `{"scope":"user","hours":1,"macs":["00-00-5E-00-53-10"]}`)
	eq(t, "filter", (*seen)[0].Get("filter"), "clientId.eq('00:00:5e:00:53:10')")
	// The report counts from the network's side: what the client received is tx.
	eq(t, "rows", get(res, "rows"), js(`[{"time":"2026-12-19T19:00:00.000Z","user":"00:00:5e:00:53:10","tx_bytes":900,"rx_bytes":100,"signal":-60,"bytes":1000}]`))
}

func TestTrafficReportUserNeedsMacs(t *testing.T) {
	env := modernEnv(t)
	contains(t, "error", env.callErr("unifi_get_traffic_report", `{"scope":"user","hours":1}`), "scope user needs macs on Network 11")
}

func TestTrafficReportMonthlyRefused(t *testing.T) {
	env := modernEnv(t)
	contains(t, "error", env.callErr("unifi_get_traffic_report", `{"scope":"site","interval":"monthly"}`), "monthly buckets aren't available on Network 11")
}

func TestTrafficReportOver30DaysRefused(t *testing.T) {
	env := modernEnv(t)
	contains(t, "error", env.callErr("unifi_get_traffic_report", `{"scope":"site","interval":"daily","hours":800}`), "at most 30 days")
}

func TestTrafficReportUnknownAttr(t *testing.T) {
	env := modernEnv(t)
	msg := env.callErr("unifi_get_traffic_report", `{"scope":"site","hours":1,"attrs":["wlan_bytes"]}`)
	contains(t, "error", msg, "wlan_bytes")
	contains(t, "lists valid", msg, "num_sta")
}

func TestTrafficReportAttrsFilter(t *testing.T) {
	env := modernEnv(t)
	onSeries(env, map[string]string{"clientCountBySite": `[{"siteId":"site-uuid-1","series":[
	 {"timestamp":1797706800000,"duration":3600000,"distinctClientCount":47,"distinctUserClientCount":45}]}]`})
	eq(t, "rows", get(env.call("unifi_get_traffic_report", `{"scope":"site","hours":1,"attrs":["num_sta"]}`), "rows"),
		js(`[{"time":"2026-12-19T19:00:00.000Z","num_sta":47}]`))
}

func TestTrafficReportDaily30Days(t *testing.T) {
	env := modernEnv(t)
	seen := onSeries(env, map[string]string{"clientCountBySite": `[{"siteId":"site-uuid-1","series":[
	 {"timestamp":1797609600000,"duration":28800000,"distinctClientCount":40},
	 {"timestamp":1797667200000,"duration":28800000,"distinctClientCount":50},
	 {"timestamp":1797696000000,"duration":28800000,"distinctClientCount":45}]}]`})
	res := env.call("unifi_get_traffic_report", `{"scope":"site","interval":"daily","hours":720,"attrs":["num_sta"]}`)
	for _, q := range *seen {
		eq(t, "period", q.Get("period"), "MONTH")
	}
	if n := len(*seen); n != 2 {
		t.Errorf("%d series requests, want 2 (one per schema)", n)
	}
	eq(t, "rows", get(res, "rows"), js(`[{"time":"2026-12-18T00:00:00.000Z","num_sta":40},{"time":"2026-12-19T00:00:00.000Z","num_sta":50}]`))
}

func TestTrafficReportUnknownEngineEmptyLegacy(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	env.mock.On("GET", `^/v2/api/stats/source$`, fixed(500, js(`{}`))).
		On("POST", `^/api/s/default/stat/report/hourly\.site$`, fixed(unifitest.OK(js(`[]`))))
	contains(t, "error", env.callErr("unifi_get_traffic_report", `{"scope":"site"}`), "statistics engine check failed")
}

func TestSpeedtestV2(t *testing.T) {
	env := modernEnv(t)
	env.mock.On("GET", `^/v2/api/site/default/speedtest$`, fixed(200, js(`{"data":[
	 {"download_mbps":892,"upload_mbps":111,"latency_ms":7,"time":1797000000000,"interface_name":"ppp0","wan_networkgroup":"WAN","id":"a"},
	 {"download_mbps":905,"upload_mbps":112,"latency_ms":8,"time":1797600000000,"interface_name":"ppp0","wan_networkgroup":"WAN","id":"b"},
	 {"download_mbps":910,"upload_mbps":110,"latency_ms":6,"time":1797650000000,"interface_name":"ppp0","wan_networkgroup":"WAN","id":"c"}]}`)))
	res := env.call("unifi_get_speedtest_results", `{"hours":48}`)
	eq(t, "items", get(res, "items"), js(`[
	 {"time":"2026-12-19T03:13:20.000Z","download_mbps":910,"upload_mbps":110,"latency_ms":6,"interface":"ppp0","wan":"WAN"},
	 {"time":"2026-12-18T13:20:00.000Z","download_mbps":905,"upload_mbps":112,"latency_ms":8,"interface":"ppp0","wan":"WAN"}]`))
}

func TestSpeedtestFallsBackOn404(t *testing.T) {
	env := modernEnv(t)
	env.mock.On("GET", `^/v2/api/site/default/speedtest$`, fixed(404, js(`{}`))).
		On("POST", `^/api/s/default/stat/report/archive\.speedtest$`, fixed(unifitest.OK(js(`[{"time":1797650000000,"xput_download":500,"xput_upload":50,"latency":9}]`))))
	eq(t, "items", get(env.call("unifi_get_speedtest_results", nil), "items"),
		js(`[{"time":"2026-12-19T03:13:20.000Z","download_mbps":500,"upload_mbps":50,"latency_ms":9}]`))
}

func TestAnomaliesModernEmptyErrors(t *testing.T) {
	env := modernEnv(t)
	env.mock.On("POST", `^/api/s/default/stat/anomalies$`, fixed(unifitest.OK(js(`[]`))))
	contains(t, "error", env.callErr("unifi_list_anomalies", nil), "Anomalies aren't available on Network 11")
}

func TestAnomaliesLegacyEmptyIsEmpty(t *testing.T) {
	env := startMock(t, toolOptions(false, false))
	onStats(env, "")
	env.mock.On("POST", `^/api/s/default/stat/anomalies$`, fixed(unifitest.OK(js(`[]`))))
	eq(t, "items", get(env.call("unifi_list_anomalies", nil), "items"), js(`[]`))
}

func TestTrafficReportRowsForOneKeyAddUp(t *testing.T) {
	env := modernEnv(t)
	env.mock.On("GET", `^/api/s/default/stat/device$`, fixed(unifitest.OK(js(`[{"type":"udm","mac":"00:00:5e:00:53:01"}]`))))
	// Two rows for one gateway, e.g. one per unit or WAN.
	onSeries(env, map[string]string{"portTrafficBySiteByDevice": `[
	 {"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:01","unitId":0,"series":[{"timestamp":1797706800000,"duration":300000,"rxBytes":10,"txBytes":1}]},
	 {"siteId":"site-uuid-1","deviceMac":"00:00:5e:00:53:01","unitId":1,"series":[{"timestamp":1797706800000,"duration":300000,"rxBytes":20,"txBytes":2}]}]`})
	eq(t, "rows", get(env.call("unifi_get_traffic_report", `{"scope":"gw","hours":1}`), "rows"),
		js(`[{"time":"2026-12-19T19:00:00.000Z","gw":"00:00:5e:00:53:01","lan-rx_bytes":30,"lan-tx_bytes":3}]`))
}

func TestAnomaliesModern403Errors(t *testing.T) {
	fixClock(t, reportNow)
	env := startMock(t, toolOptions(false, false))
	env.mock.On("GET", `^/v2/api/stats/source$`, fixed(403, js(`{}`))).
		On("POST", `^/api/s/default/stat/anomalies$`, fixed(unifitest.OK(js(`[]`))))
	contains(t, "error", env.callErr("unifi_list_anomalies", nil), "Full Admin")
}

func TestTrafficReportIntervalCoarsened(t *testing.T) {
	env := modernEnv(t)
	onSeries(env, map[string]string{"clientCountBySite": `[{"siteId":"site-uuid-1","series":[{"timestamp":1797696000000,"duration":28800000,"distinctClientCount":4}]}]`})
	res := env.call("unifi_get_traffic_report", `{"scope":"site","hours":300,"attrs":["num_sta"]}`)
	eq(t, "interval", get(res, "interval"), "8hours")
	eq(t, "rows", get(res, "rows"), js(`[{"time":"2026-12-19T16:00:00.000Z","num_sta":4}]`))
}
