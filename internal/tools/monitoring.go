package tools

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

var reportAttrs = map[string][]string{
	"site": {"bytes", "wan-tx_bytes", "wan-rx_bytes", "wlan_bytes", "num_sta", "lan-num_sta", "wlan-num_sta", "time"},
	"user": {"rx_bytes", "tx_bytes", "time"},
	"ap":   {"bytes", "num_sta", "time"},
	"gw":   {"time", "mem", "cpu", "loadavg_5", "lan-rx_bytes", "lan-tx_bytes", "wan-rx_bytes", "wan-tx_bytes"},
}

var defaultLookbackHours = map[string]float64{"5minutes": 12, "hourly": 24 * 7, "daily": 24 * 30, "monthly": 24 * 365}

// systemLogPayload is the request body for /v2/api/site/<site>/system-log/<class>, with the class-specific filters the UI sends.
func systemLogPayload(cls string, start, end, pageNumber, pageSize float64) *Obj {
	p := ojson.New("pageNumber", pageNumber, "pageSize", pageSize, "timestampFrom", start, "timestampTo", end)
	list := ojson.Strings
	switch cls {
	case "next-ai-alert":
		p.Set("nextAiCategory", list([]string{"CLIENT", "DEVICE", "INTERNET", "VPN"}))
	case "admin-activity":
		p.Set("activity_keys", list([]string{"ACCESSED_NETWORK_WEB", "ACCESSED_NETWORK_IOS", "ACCESSED_NETWORK_ANDROID"}))
		p.Set("change_keys", list([]string{"CLIENT", "DEVICE", "HOTSPOT", "INTERNET", "NETWORK", "PROFILE", "ROUTING", "SECURITY", "SYSTEM", "VPN", "WIFI"}))
	case "update-alert":
		p.Set("systemLogDeviceTypes", list([]string{"GATEWAYS", "SWITCHES", "ACCESS_POINT", "SMART_POWER", "BUILDING_TO_BUILDING_BRIDGES", "UNIFI_LTE"}))
	case "client-alert":
		p.Set("clientType", list([]string{"GUEST", "TELEPORT", "VPN", "WIRELESS", "RADIUS", "WIRED"}))
		p.Set("guestAuthorizationMethod", list([]string{"FACEBOOK_SOCIAL_GATEWAY", "FREE_TRIAL", "GOOGLE_SOCIAL_GATEWAY", "NONE", "PASSWORD", "PAYMENT", "RADIUS", "VOUCHER"}))
	case "threat-alert":
		p.Set("threatTypes", list([]string{"HONEYPOT", "THREAT"}))
	case "triggers":
		p.Set("triggerTypes", list([]string{"TRAFFIC_RULE", "TRAFFIC_ROUTE", "FIREWALL_RULE"}))
	}
	return p
}

func logEntries(res any) []any {
	if a, ok := ojson.Arr(res); ok {
		return a
	}
	return arr(ojson.Coalesce(ojson.Get(res, "data"), ojson.Get(res, "logs"), []any{}))
}

func summarizeLogEntry(e *Obj) *Obj {
	g := e.Get
	params := ojson.Coalesce(g("parameters"), ojson.New())
	return unifi.Compact(
		"time", unifi.IsoTime(ojson.Coalesce(g("timestamp"), g("time"))),
		"key", ojson.Coalesce(g("key"), g("type")),
		"category", g("category"),
		"severity", g("severity"),
		"title", ojson.Coalesce(ojson.Get(g("title"), "text"), g("title"), fillLogText(g("title_raw"), params)),
		"message", ojson.Coalesce(ojson.Get(g("message"), "text"), g("message"), g("msg"), fillLogText(g("message_raw"), params)),
		"device", ojson.Coalesce(ojson.Get(params, "DEVICE", "name"), ojson.Get(params, "DEVICE", "id")),
		"client", ojson.Coalesce(ojson.Get(params, "CLIENT", "name"), ojson.Get(params, "CLIENT", "hostname"), ojson.Get(params, "CLIENT", "id")),
	)
}

var logPlaceholder = regexp.MustCompile(`\{([A-Z0-9_]+)\}`)

// fillLogText replaces {NAME} placeholders in a v2 system log message_raw or
// title_raw with the entry's parameters (their name, or id), as the UI does.
func fillLogText(raw any, params any) any {
	s, ok := raw.(string)
	if !ok {
		return raw
	}
	return logPlaceholder.ReplaceAllStringFunc(s, func(m string) string {
		p := ojson.Get(params, m[1:len(m)-1])
		if v := ojson.Coalesce(ojson.Get(p, "name"), ojson.Get(p, "id")); !ojson.IsNullish(v) {
			return ojson.String(v)
		}
		return m
	})
}

// alarmSeverities are the v2 system log severities, lowest first.
var alarmSeverities = []string{"LOW", "MEDIUM", "HIGH", "VERY_HIGH"}

// v2Alarms reads alarms from the v2 system log (Network 10.6 and later, where
// the classic list/alarm is gone): entries at or above min_severity.
func v2Alarms(ctx context.Context, client *unifi.Client, a Args, site string, l listing) (*Obj, error) {
	minSev := strings.ToUpper(a.Str("min_severity"))
	if minSev == "" {
		minSev = "HIGH"
	}
	var sevs []string
	for i, s := range alarmSeverities {
		if s == minSev {
			sevs = alarmSeverities[i:]
		}
	}
	end := nowMs()
	start := end - a.NumOr("hours", 168)*3600000
	want := l.fetch(a)
	const pageSize = 500
	var entries []any
	var serverTotal any = U
	for page := 0.0; float64(len(entries)) < want; page++ {
		body := ojson.New("severities", ojson.Strings(sevs), "timestampFrom", start, "timestampTo", end, "type", "GENERAL", "pageNumber", page, "pageSize", math.Min(pageSize, want))
		res, err := client.V2PostRead(ctx, site, "system-log/all", body)
		if err != nil {
			return nil, err
		}
		got := logEntries(res)
		entries = append(entries, got...)
		serverTotal = ojson.Coalesce(ojson.Get(res, "total_element_count"), ojson.Get(res, "totalElementCount"))
		if len(got) == 0 || float64(len(got)) < math.Min(pageSize, want) || (ojson.Truthy(serverTotal) && float64(len(entries)) >= ojson.ToNumber(serverTotal)) {
			break
		}
	}
	if entries == nil {
		entries = []any{}
	}
	sortDesc(entries, 0, "timestamp")
	res := l.result(a, entries, func(e *Obj) any {
		return ojson.New("id", e.Get("id")).Assign(summarizeLogEntry(e), unifi.Compact("status", e.Get("status")))
	}, nil)
	if !l.narrows(a) && ojson.Truthy(serverTotal) && ojson.ToNumber(serverTotal) > ojson.ToNumber(res.Get("total")) {
		res.Set("total", serverTotal)
	}
	return res, nil
}

// isRuleHit reports whether a v2 system log entry is a firewall policy or
// traffic rule hit: a SECURITY entry that isn't an IPS threat or honeypot alert
// (those are the threat-alert class).
func isRuleHit(e any) bool {
	key := strings.ToUpper(sval(ojson.Get(e, "key")))
	return ojson.StrictEq(ojson.Get(e, "category"), "SECURITY") && !strings.Contains(key, "THREAT") && !strings.Contains(key, "HONEYPOT")
}

// maxRuleHitScan caps how many system log entries the triggers fallback reads.
const maxRuleHitScan = 5000

// v2RuleHits reads firewall and traffic rule hits from system-log/all, for
// Network 10.6 and later, where system-log/triggers is gone (HTTP 404). The
// server can't filter by category, so it pages through the log, keeps the rule
// hits and returns page `page` of `pageSize` of them.
// total is the number of hits when the whole window was read, else undefined;
// capped says the search stopped at maxRuleHitScan entries.
func v2RuleHits(ctx context.Context, client *unifi.Client, site string, start, end, page, pageSize float64) (hits []any, total any, capped bool, err error) {
	want := (page + 1) * pageSize
	const chunk = 500
	scanned := 0.0
	exhausted := false
	for p := 0.0; float64(len(hits)) < want; p++ {
		if scanned >= maxRuleHitScan {
			capped = true
			break
		}
		body := ojson.New("severities", ojson.Strings(alarmSeverities), "timestampFrom", start, "timestampTo", end, "type", "GENERAL", "pageNumber", p, "pageSize", float64(chunk))
		res, err := client.V2PostRead(ctx, site, "system-log/all", body)
		if err != nil {
			return nil, nil, false, err
		}
		got := logEntries(res)
		scanned += float64(len(got))
		hits = append(hits, ojson.Filter(got, isRuleHit)...)
		serverTotal := ojson.Coalesce(ojson.Get(res, "total_element_count"), ojson.Get(res, "totalElementCount"))
		if len(got) < chunk || (ojson.Truthy(serverTotal) && scanned >= ojson.ToNumber(serverTotal)) {
			exhausted = true
			break
		}
	}
	total = U
	if exhausted {
		total = float64(len(hits))
	}
	from := int(math.Min(page*pageSize, float64(len(hits))))
	to := int(math.Min(want, float64(len(hits))))
	return hits[from:to], total, capped, nil
}

// sortDesc sorts by a numeric field, newest (largest) first; missing values count as fallback.
func sortDesc(list []any, fallback float64, fields ...string) {
	val := func(x any) float64 {
		vals := make([]any, 0, len(fields)+1)
		for _, f := range fields {
			vals = append(vals, ojson.Get(x, f))
		}
		return ojson.ToNumber(ojson.Coalesce(append(vals, fallback)...))
	}
	ojson.SortStable(list, func(x, y any) float64 { return val(y) - val(x) })
}

// moreEvents is the note on an event list cut off by the number requested.
const moreEvents = "There may be more events than were read, so total isn't the full number: raise limit or shorten hours."

// withNote adds a note to a list result, unless it is Undefined.
func withNote(res *Obj, note any) *Obj {
	if !ojson.IsUndefined(note) {
		res.Set("note", note)
	}
	return res
}

func registerMonitoring(c *Context) {
	client := c.Client
	recent := func(search ...string) listing { return listing{Search: search, Limit: 100} }

	eventList := recent("key", "subsystem", "message", "title", "category", "device", "client")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_events", Title: "List recent events",
		Description: "List recent controller events, newest first (default last 24 hours): client connects and roams, device restarts, upgrades and the like, with time, key, subsystem and message. Falls back to the v2 system log's device and client alerts where the classic event log is gone or empty. For other log classes (admin activity, threats, VPN...) use unifi_get_system_log; for unresolved problems use unifi_list_alarms.",
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Max(24*30).Opt().D("Look back this many hours (default 24; the classic event log rounds fractions up to whole hours)")),
			eventList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			s := c.site(a)
			hours := a.NumOr("hours", 24)
			limit := eventList.fetch(a)
			var legacyErr error
			var legacyError any = U
			res, err := client.SitePostRead(ctx, s, "stat/event", ojson.New("within", math.Ceil(hours), "_limit", limit, "_sort", "-time"))
			if err != nil {
				legacyErr, legacyError = err, err.Error()
			} else if events := arr(res); len(events) > 0 {
				return withNote(eventList.result(a, events, func(e *Obj) any {
					return unifi.Compact("time", ojson.Coalesce(unifi.IsoTime(e.Get("time")), e.Get("datetime")), "key", e.Get("key"), "subsystem", e.Get("subsystem"), "message", e.Get("msg"))
				}, nil), ojson.If(float64(len(events)) >= limit, moreEvents, U)), nil
			}
			end := nowMs()
			start := end - hours*3600000
			var entries []any
			var notes []string
			var failed []error
			more, missing := false, 0
			for _, cls := range []string{"device-alert", "client-alert"} {
				r, err := client.V2PostRead(ctx, s, "system-log/"+cls, systemLogPayload(cls, start, end, 0, limit))
				if err != nil {
					failed = append(failed, err)
					if httpStatus(err) == 404 {
						missing++
					}
					notes = append(notes, fmt.Sprintf("The %s entries are missing, because that log couldn't be read: %v.", cls, err))
					continue
				}
				got := logEntries(r)
				total, known := ojson.Num(ojson.Coalesce(ojson.Get(r, "total_element_count"), ojson.Get(r, "totalElementCount")))
				if (known && total > float64(len(got))) || (!known && float64(len(got)) >= limit) {
					more = true
				}
				entries = append(entries, got...)
			}
			if len(failed) == 2 {
				if legacyErr != nil {
					failed = append([]error{legacyErr}, failed...)
				}
				// A version without the v2 log (404) whose classic log answered has no events.
				if legacyErr != nil || missing < 2 {
					return nil, fmt.Errorf("The events couldn't be read: %w", errors.Join(failed...))
				}
				notes = nil
			}
			if more {
				notes = append(notes, moreEvents)
			}
			if entries == nil {
				entries = []any{}
			}
			sortDesc(entries, 0, "timestamp")
			return withNote(ojson.New(
				"source", "v2 system-log (device-alert, client-alert)",
				"legacy_error", legacyError,
			).Assign(eventList.result(a, entries, func(e *Obj) any { return summarizeLogEntry(e) }, nil)), ojson.If(len(notes) > 0, strings.Join(notes, " "), U)), nil
		},
	})

	alarmList := recent("key", "subsystem", "message")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_alarms", Title: "List alarms",
		Description: "List controller alarms (alerts), newest first, with time, key, subsystem and message; archived alarms are left out unless include_archived. On Network 10.6+, where the classic alarm list is gone, returns the v2 system log's entries of min_severity (default high) from the last hours (default 168) instead. For the full event history use unifi_list_events.",
		Input: props(
			siteArg(),
			P("include_archived", Bool().Opt().D("Include archived alarms (classic alarm list)")),
			P("hours", Number().Positive().Max(24*90).Opt().D("Look back this many hours (system log; default 168)")),
			P("min_severity", Enum("low", "medium", "high", "very_high").Opt().D("Lowest severity to include (system log; default high)")),
			alarmList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			s := c.site(a)
			res, err := client.SiteGet(ctx, s, "list/alarm", nil)
			if err != nil {
				v2, v2err := v2Alarms(ctx, client, a, s, alarmList)
				if v2err != nil {
					return nil, fmt.Errorf("%v; the v2 system log also failed: %v", err, v2err)
				}
				return ojson.New("source", "v2 system-log (all)", "legacy_error", err.Error()).Assign(v2), nil
			}
			alarms := arr(res)
			if !a.Truthy("include_archived") {
				alarms = ojson.Filter(alarms, func(x any) bool { return !ojson.Truthy(ojson.Get(x, "archived")) })
			}
			sortDesc(alarms, 0, "time")
			return alarmList.result(a, alarms, func(x *Obj) any {
				return unifi.Compact(
					"id", x.Get("_id"),
					"time", ojson.Coalesce(unifi.IsoTime(x.Get("time")), x.Get("datetime")),
					"key", x.Get("key"),
					"subsystem", x.Get("subsystem"),
					"message", x.Get("msg"),
					"archived", ojson.OrUndefined(x.Get("archived")),
				)
			}, nil), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_archive_alarms", Title: "Archive alarms",
		Description: "Archive one alarm by ID, or all alarms when no ID is given. Archived alarms can't be restored.",
		Gate:        Write, Destructive: boolPtr(true),
		Input: props(siteArg(), P("id", Str().Opt().D("Alarm ID; omit to archive all alarms"))),
		Handler: func(ctx context.Context, a Args) (any, error) {
			var err error
			if a.Has("id") && !a.Truthy("id") {
				return nil, errorf("id is empty: pass an alarm ID, or leave id out to archive all alarms")
			}
			if a.Truthy("id") {
				_, err = client.Cmd(ctx, c.site(a), "evtmgr", "archive-alarm", ojson.New("_id", a.Get("id")))
			} else {
				_, err = client.Cmd(ctx, c.site(a), "evtmgr", "archive-all-alarms", nil)
			}
			if err != nil {
				return nil, err
			}
			return ojson.New("archived", ojson.Coalesce(a.Get("id"), "all")), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_get_traffic_report", Title: "Get traffic/usage report",
		Description: "Get historical time-series statistics in buckets of 5 minutes to a month. scope=site for whole-site traffic and client counts, gw for gateway CPU/memory/WAN traffic, ap for per-AP traffic, user for per-client traffic (pass macs). On Network 11 it reads the new statistics engine and returns {source, interval, from, to, rows}: up to 720 hours and no monthly buckets. The engine keeps hourly points for a week and 8-hour points beyond, so finer buckets are coarsened (with a note), and daily buckets over a week can put up to an hour on the neighbouring day outside UTC. For traffic by application use unifi_get_dpi_stats.",
		Input: props(
			siteArg(),
			P("scope", Enum("site", "gw", "ap", "user").D("What to report on")),
			P("interval", Enum("5minutes", "hourly", "daily", "monthly").Opt().D("Bucket size (default hourly)")),
			P("hours", Number().Positive().Opt().D("Look back this many hours (default: 12 for 5minutes, 168 for hourly, 720 for daily, 8760 for monthly)")),
			P("macs", Array(Str()).Opt().D("Limit to these device/client MACs (ap and user scopes)")),
			P("attrs", Array(Str()).Opt().D("Override the attributes to fetch, e.g. ['rx_bytes','tx_bytes','time']")),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			interval := a.Str("interval")
			if interval == "" {
				interval = "hourly"
			}
			scope := a.Str("scope")
			end := nowMs()
			start := end - a.NumOr("hours", defaultLookbackHours[interval])*3600000
			src, err := c.stats.source(ctx, client)
			if err != nil {
				return nil, err
			}
			if src == statsModern {
				return c.modernTrafficReport(ctx, a, scope, interval, start, end)
			}
			attrs := a.Arr("attrs")
			if attrs == nil {
				attrs = ojson.Strings(reportAttrs[scope])
			}
			if !ojson.Includes(attrs, "time") {
				attrs = append(attrs, "time")
			}
			body := ojson.New("attrs", attrs, "start", start, "end", end)
			if list := a.Arr("macs"); len(list) > 0 {
				norm, err := macs(list)
				if err != nil {
					return nil, err
				}
				body.Set("macs", norm)
			}
			res, err := client.SitePostRead(ctx, c.site(a), "stat/report/"+interval+"."+scope, body)
			if err != nil {
				return nil, err
			}
			if src == statsUnknown && len(arr(res)) == 0 {
				return nil, errorf("The legacy report returned nothing and the Network 11 statistics engine check failed; retry the call.")
			}
			return mapObjs(res, func(row *Obj) any {
				rest := row.Without("oid", "o", "site_id")
				rest.Set("time", unifi.IsoTime(rest.Get("time")))
				rest.Set("oid", ojson.If(scope == "site", U, row.Get("oid")))
				return unifi.CompactObj(rest)
			}), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_get_dpi_stats", Title: "Get DPI statistics",
		Description: "Get deep packet inspection (traffic identification) statistics, by application or by category, biggest first: site-wide, or per client when macs are given. Uses the v2 traffic endpoint (Network 9+), with names from the official API when an API key is configured, and falls back to the classic stat/sitedpi on older versions. Requires traffic identification to be enabled.",
		Input: props(
			siteArg(),
			P("by", Enum("app", "category").Opt().D("Group by application or category (default category)")),
			P("macs", Array(Str()).Opt().D("Client MACs to report on instead of the whole site")),
			P("hours", Number().Positive().Max(24*90).Opt().D("Look back this many hours (default 24; not supported by the classic endpoint)")),
			P("limit", Int().Positive().Max(1000).Opt().D("Top rows to return per list (default 25)")),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			s := c.site(a)
			var norm []any
			if list := a.Arr("macs"); len(list) > 0 {
				var err error
				if norm, err = macs(list); err != nil {
					return nil, err
				}
			}
			v2, v2err := v2DPIStats(ctx, c, a, s, norm)
			if v2err == nil {
				return v2, nil
			}
			typ := "by_cat"
			if a.Str("by") == "app" {
				typ = "by_app"
			}
			var res any
			var err error
			if len(norm) > 0 {
				res, err = client.SitePostRead(ctx, s, "stat/stadpi", ojson.New("type", typ, "macs", norm))
			} else {
				res, err = client.SitePostRead(ctx, s, "stat/sitedpi", ojson.New("type", typ))
			}
			if err != nil {
				return nil, fmt.Errorf("%v; the v2 traffic endpoint also failed: %v", err, v2err)
			}
			return ojson.New("source", "classic stat/"+ojson.String(ojson.If(len(norm) > 0, "stadpi", "sitedpi")), "v2_error", v2err.Error(), "data", res), nil
		},
	})

	speedtestList := recent("server")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_get_speedtest_results", Title: "Get speed test history",
		Description: "List the gateway's WAN speed test results, newest first (default last 168 hours): time, download and upload in Mbps, latency in ms, and the test server (older versions) or WAN interface (Network 11, from the v2 speedtest history).",
		Hints: []Hint{
			seeTool("unifi_run_speedtest", "Start a new test with unifi_run_speedtest."),
		},
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Opt().D("Look back this many hours (default 168)")),
			speedtestList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			end := nowMs()
			// Network 11 keeps the history behind the v2 speedtest endpoint.
			if v2, err := client.V2(ctx, "GET", c.site(a), "speedtest", ojson.Undefined); err == nil {
				data := ojson.Get(v2, "data")
				if ojson.IsUndefined(data) {
					data = v2
				}
				var results []any
				for _, r := range arr(data) {
					if ojson.ToNumber(ojson.Get(r, "time")) >= end-a.NumOr("hours", 168)*3600000 {
						results = append(results, r)
					}
				}
				sortDesc(results, 0, "time")
				return speedtestList.result(a, results, func(r *Obj) any {
					return unifi.Compact(
						"time", unifi.IsoTime(r.Get("time")),
						"download_mbps", r.Get("download_mbps"),
						"upload_mbps", r.Get("upload_mbps"),
						"latency_ms", r.Get("latency_ms"),
						"interface", r.Get("interface_name"),
						"wan", r.Get("wan_networkgroup"),
					)
				}, nil), nil
			} else if httpStatus(err) != 404 {
				return nil, err
			}
			res, err := client.SitePostRead(ctx, c.site(a), "stat/report/archive.speedtest", ojson.New(
				"attrs", ojson.Strings([]string{"xput_download", "xput_upload", "latency", "rundate", "server", "time"}),
				"start", end-a.NumOr("hours", 168)*3600000,
				"end", end,
			))
			if err != nil {
				return nil, err
			}
			results := arr(res)
			sortDesc(results, 0, "time", "rundate")
			return speedtestList.result(a, results, func(r *Obj) any {
				return unifi.Compact(
					"time", unifi.IsoTime(ojson.Coalesce(r.Get("time"), r.Get("rundate"))),
					"download_mbps", r.Get("xput_download"),
					"upload_mbps", r.Get("xput_upload"),
					"latency_ms", r.Get("latency"),
					"server", ojson.Coalesce(ojson.Get(r.Get("server"), "city"), ojson.Get(r.Get("server"), "name")),
				)
			}, nil), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_run_speedtest", Title: "Run WAN speed test",
		Description: "Start a WAN speed test on the gateway. Results appear in unifi_get_speedtest_results after a minute or so.",
		Gate:        Write,
		Input:       props(siteArg()),
		Handler: func(ctx context.Context, a Args) (any, error) {
			if _, err := client.Cmd(ctx, c.site(a), "devmgr", "speedtest", nil); err != nil {
				return nil, err
			}
			return ojson.New("started", true), nil
		},
	})

	rogueList := recent("ssid", "bssid", "vendor", "seen_by_ap")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_rogue_aps", Title: "List neighbouring/rogue APs",
		Description: "List access points your APs can hear (neighbours and ones flagged as rogue), strongest first (default seen in the last 24 hours): SSID, BSSID, channel, band, signal, security, vendor, which of your APs saw it and when.",
		Hints: []Hint{
			seeTool("unifi_get_rf_scan", "For per-channel interference use unifi_get_rf_scan."),
		},
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Opt().D("Seen within this many hours (default 24; fractions are rounded up to whole hours)")),
			P("rogue_only", Bool().Opt().D("Only APs flagged as rogue")),
			rogueList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			res, err := client.SitePostRead(ctx, c.site(a), "stat/rogueap", ojson.New("within", math.Ceil(a.NumOr("hours", 24))))
			if err != nil {
				return nil, err
			}
			aps := arr(res)
			if a.Truthy("rogue_only") {
				aps = ojson.Filter(aps, func(x any) bool { return ojson.Truthy(ojson.Get(x, "is_rogue")) })
			}
			sortDesc(aps, -999, "rssi")
			return rogueList.result(a, aps, func(x *Obj) any {
				return unifi.Compact(
					"ssid", x.Get("essid"),
					"bssid", x.Get("bssid"),
					"channel", x.Get("channel"),
					"band", ojson.Coalesce(x.Get("band"), x.Get("radio")),
					"signal_dbm", x.Get("signal"),
					"rssi", x.Get("rssi"),
					"security", x.Get("security"),
					"vendor", x.Get("oui"),
					"seen_by_ap", x.Get("ap_mac"),
					"rogue", ojson.OrUndefined(x.Get("is_rogue")),
					"last_seen", unifi.IsoTime(x.Get("last_seen")),
				)
			}, nil), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_get_system_log", Title: "Get system log",
		Description: "Read one class of the v2 system log (Network 8+), paged (default 50 entries from the last 168 hours): device-alert (default), client-alert, admin-activity (logins and config changes), update-alert, threat-alert (IPS/honeypot), vpn-alert, triggers (firewall policy and traffic rule hits; on Network 10.6+, where that class is gone, read from the full log and filtered here) or next-ai-alert. Entries have time, key, category, severity, title, message, device and client. unifi_list_events reads the classic event log.",
		Input: props(
			siteArg(),
			P("class", Enum("device-alert", "client-alert", "admin-activity", "update-alert", "threat-alert", "vpn-alert", "triggers", "next-ai-alert").Opt().D("Log class (default device-alert)")),
			P("hours", Number().Positive().Max(24*90).Opt().D("Look back this many hours (default 168)")),
			P("page", Int().Min(0).Opt().D("Page number, from 0")),
			P("page_size", Int().Min(1).Max(500).Opt().D("Entries per page (default 50)")),
			P("raw", Bool().Opt().D("Return raw entries")),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			cls := a.Str("class")
			if cls == "" {
				cls = "device-alert"
			}
			end := nowMs()
			start := end - a.NumOr("hours", 168)*3600000
			page := a.NumOr("page", 0)
			pageSize := a.NumOr("page_size", 50)
			res, err := client.V2PostRead(ctx, c.site(a), "system-log/"+cls, systemLogPayload(cls, start, end, page, pageSize))
			var entries []any
			var total, source any = U, U
			var apiErr *unifi.Error
			capped := false
			switch {
			case err != nil && cls == "triggers" && errors.As(err, &apiErr) && apiErr.Status == 404:
				// Network 10.6+ has no triggers class; the hits are in system-log/all.
				entries, total, capped, err = v2RuleHits(ctx, client, c.site(a), start, end, page, pageSize)
				if err != nil {
					return nil, err
				}
				source = "v2 system-log (all), SECURITY entries other than threats"
			case err != nil:
				return nil, err
			default:
				entries = logEntries(res)
				total = ojson.Coalesce(ojson.Get(res, "totalElementCount"), ojson.Get(res, "total_element_count"), ojson.Get(res, "total"))
			}
			// Raw entries are redacted like every other raw output.
			shown := unifi.RedactSecrets(entries)
			if !a.Truthy("raw") {
				shown = mapObjs(entries, func(e *Obj) any { return summarizeLogEntry(e) })
			}
			out := unifi.Compact("class", cls, "source", source, "page", page, "total", total, "returned", len(entries), "items", shown)
			if capped {
				out.Set("note", fmt.Sprintf("Only the newest %d log entries were searched; use a shorter hours window to see older hits.", maxRuleHitScan))
			}
			return out, nil
		},
	})

	sessionList := recent("name", "hostname", "mac", "ip", "ssid", "network", "ap_mac")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_client_sessions", Title: "List client sessions",
		Description: "List client connection sessions, newest first (default last 168 hours): client, IP, connect and disconnect times, duration, AP, SSID, network and bytes; filter by client MAC or guest/user.",
		Hints: []Hint{
			seeTool("unifi_list_clients", "For who is connected now use unifi_list_clients."),
		},
		Input: props(
			siteArg(),
			P("mac", Str().Opt().D("Only sessions for this client")),
			P("type", Enum("all", "user", "guest").Opt().D("Client type (default all)")),
			P("hours", Number().Positive().Max(24*90).Opt().D("Look back this many hours (default 168)")),
			sessionList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			end := math.Floor(nowMs() / 1000)
			body := ojson.New("type", ojson.Coalesce(a.Get("type"), "all"), "start", end-ojson.Round(a.NumOr("hours", 168)*3600), "end", end)
			if a.Truthy("mac") {
				m, err := mac(a.Get("mac"))
				if err != nil {
					return nil, err
				}
				body.Set("mac", m)
			}
			res, err := client.SitePostRead(ctx, c.site(a), "stat/session", body)
			if err != nil {
				return nil, err
			}
			sessions := arr(res)
			sortDesc(sessions, 0, "assoc_time")
			return sessionList.result(a, sessions, func(x *Obj) any {
				return unifi.Compact(
					"mac", x.Get("mac"),
					"name", ojson.Coalesce(x.Get("name"), x.Get("hostname")),
					"ip", x.Get("ip"),
					"connected", unifi.IsoTime(x.Get("assoc_time")),
					"disconnected", unifi.IsoTime(x.Get("disassoc_time")),
					"duration", unifi.Duration(x.Get("duration")),
					"ap_mac", x.Get("ap_mac"),
					"ssid", x.Get("essid"),
					"network", x.Get("network"),
					"guest", ojson.OrUndefined(x.Get("is_guest")),
					"rx_bytes", x.Get("rx_bytes"),
					"tx_bytes", x.Get("tx_bytes"),
				)
			}, nil), nil
		},
	})

	authList := recent("mac", "ip", "method", "voucher")
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_guest_authorizations", Title: "List guest authorizations",
		Description: "List guest portal/hotspot authorizations, newest first (default last 168 hours): client MAC and IP, method, voucher code, start and end, bytes and expired flag.",
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Max(24*365).Opt().D("Look back this many hours (default 168)")),
			authList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			end := math.Floor(nowMs() / 1000)
			res, err := client.SitePostRead(ctx, c.site(a), "stat/authorization", ojson.New("start", end-ojson.Round(a.NumOr("hours", 168)*3600), "end", end))
			if err != nil {
				return nil, err
			}
			auths := arr(res)
			sortDesc(auths, 0, "start")
			return authList.result(a, auths, func(x *Obj) any {
				return unifi.Compact(
					"id", x.Get("_id"),
					"mac", x.Get("mac"),
					"ip", x.Get("ip"),
					"method", x.Get("authorized_by"),
					"voucher", x.Get("voucher_code"),
					"start", unifi.IsoTime(x.Get("start")),
					"end", unifi.IsoTime(x.Get("end")),
					"rx_bytes", x.Get("rx_bytes"),
					"tx_bytes", x.Get("tx_bytes"),
					"expired", ojson.OrUndefined(x.Get("expired")),
				)
			}, nil), nil
		},
	})

	anomalyList := recent()
	c.add(Def{
		Toolset: "monitoring", Name: "unifi_list_anomalies", Title: "List anomalies",
		Description: "List anomalies the controller detected per client or device (e.g. high latency, DNS timeouts, poor WiFi experience), default last 24 hours. Rows are returned as the controller reports them. Network 11 no longer reports anomalies, so there the tool returns an error rather than an empty list.",
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Max(24*30).Opt().D("Look back this many hours (default 24)")),
			anomalyList.args(),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			end := nowMs()
			res, err := client.SitePostRead(ctx, c.site(a), "stat/anomalies", ojson.New("start", end-a.NumOr("hours", 24)*3600000, "end", end))
			if err != nil {
				return nil, err
			}
			if len(arr(res)) == 0 {
				src, err := c.stats.source(ctx, client)
				if err != nil {
					return nil, err
				}
				if src == statsModern {
					return nil, errorf("Anomalies aren't available on Network 11: the controller answers stat/anomalies with no rows and has no replacement, so an empty list wouldn't mean none were found.")
				}
			}
			// Row shape varies by version, so rows are returned as-is apart from readable timestamps.
			return anomalyList.result(a, arr(res), func(r *Obj) any {
				t := r.Get("time")
				out := ojson.New("time", ojson.Coalesce(unifi.IsoTime(t), t))
				out.Assign(r.Without("time"))
				return unifi.CompactObj(out)
			}, nil), nil
		},
	})

	c.add(Def{
		Toolset: "monitoring", Name: "unifi_get_dashboard", Title: "Get dashboard metrics",
		Description: "Get the aggregated dashboard the UniFi UI shows: WAN/ISP quality history (latency, packet loss, availability, throughput), WiFi experience and client mix. v2 API, Network 7.4+; large response.",
		Input: props(
			siteArg(),
			P("hours", Number().Positive().Max(24*30).Opt().D("History window in hours (default 24)")),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			seconds := ojson.Round(a.NumOr("hours", 24) * 3600)
			return client.V2Query(ctx, "GET", c.site(a), "aggregated-dashboard", []unifi.Param{{Key: "historySeconds", Value: seconds}})
		},
	})

	registerTrafficFlows(c)
}
