package tools

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

// reportPart is one Network 11 series read for a traffic report scope:
// its metrics map to the legacy report's field names. filter says which
// rows the series is narrowed to: "gateway", "device" (each AP), "client"
// (each of macs) or "" (the whole site).
type reportPart struct {
	schema string
	fields map[string]string
	nested *nestedGroup
	filter string
}

// modernReport maps each traffic report scope to the series that answer it on Network 11.
var modernReport = map[string][]reportPart{
	"site": {
		{schema: "wanBySite", fields: map[string]string{"rxBytes": "wan-rx_bytes", "txBytes": "wan-tx_bytes", "avgLatencyMs": "latency_ms", "avgAvailabilityPct": "availability_pct"}},
		{schema: "clientCountBySite", fields: map[string]string{"distinctClientCount": "num_sta", "distinctUserClientCount": "num_user"}},
	},
	"gw": {
		{schema: "wanBySiteByDevice", filter: "gateway", fields: map[string]string{"rxBytes": "wan-rx_bytes", "txBytes": "wan-tx_bytes", "avgLatencyMs": "latency_ms"}},
		// A gateway's port series leaves out its WAN ports, so this is the LAN side.
		{schema: "portTrafficBySiteByDevice", filter: "gateway", fields: map[string]string{"rxBytes": "lan-rx_bytes", "txBytes": "lan-tx_bytes"}},
		{schema: "systemBySiteByDevice", filter: "gateway", fields: map[string]string{"avgCpuUtilizationPct": "cpu", "avgMemoryUtilizationPct": "mem", "avgTemperatureC": "temperature_c"}},
	},
	"ap": {
		{schema: "wirelessBySiteByDevice", filter: "device", nested: &nestedGroup{Group: "byRadioBand", Key: "radioBand"}, fields: map[string]string{
			"rxBytes": "rx_bytes", "txBytes": "tx_bytes", "distinctClientCount": "num_sta", "avgClientSatisfactionScore": "satisfaction",
			"wifiTxRetryPackets": "tx_retries", "wifiTxAttemptPackets": "wifi_tx_attempts", "wifiTxDroppedPackets": "wifi_tx_dropped",
		}},
	},
	// Client series count from the client's side and the legacy report from
	// the network's, so a client's rx is the report's tx.
	"user": {
		{schema: "activityBySiteByClient", filter: "client", fields: map[string]string{"rxBytes": "tx_bytes", "txBytes": "rx_bytes", "avgSignalDbm": "signal", "avgSatisfactionScore": "satisfaction"}},
	},
}

// scopeKey is the field that names the device or client a row is about.
var scopeKey = map[string]string{"gw": "gw", "ap": "ap", "user": "user"}

// reportNames lists the fields a scope's rows can carry, for attrs.
func reportNames(scope string) []string {
	var names []string
	for _, p := range modernReport[scope] {
		for _, n := range p.fields {
			names = append(names, n)
		}
	}
	if scope == "site" {
		names = append(names, "rx_bytes", "tx_bytes")
	}
	if scope == "site" || scope == "user" || scope == "ap" {
		names = append(names, "bytes")
	}
	sort.Strings(names)
	return names
}

// modernTrafficReport answers unifi_get_traffic_report from Network 11's statistics engine.
func (c *Context) modernTrafficReport(ctx context.Context, a Args, scope, interval string, start, end float64) (any, error) {
	client := c.Client
	site := c.site(a)
	if interval == "monthly" {
		return nil, errorf("monthly buckets aren't available on Network 11; use daily with hours ≤ 720")
	}
	period, err := periodFor(start, end)
	if err != nil {
		return nil, err
	}
	interval, note := effectiveInterval(interval, period)
	keep, err := reportAttrsFilter(scope, a.Arr("attrs"))
	if err != nil {
		return nil, err
	}
	var targets []string
	switch scope {
	case "gw":
		gw, err := gatewayMac(ctx, client, site)
		if err != nil {
			return nil, err
		}
		targets = []string{gw}
	case "ap", "user":
		norm, err := macs(a.Arr("macs"))
		if err != nil {
			return nil, err
		}
		for _, m := range norm {
			targets = append(targets, m.(string))
		}
		if scope == "user" && len(targets) == 0 {
			return nil, errorf("scope user needs macs on Network 11")
		}
	}
	loc := time.UTC
	if interval == "daily" {
		loc = c.stats.location(ctx, client, site)
	}

	// Rows per device or client (one group for the site), each folded from every part.
	type group struct {
		key   string
		parts []map[float64]*Obj
	}
	var groups []*group
	byKey := map[string]*group{}
	groupFor := func(key string) *group {
		g := byKey[key]
		if g == nil {
			g = &group{key: key}
			byKey[key] = g
			groups = append(groups, g)
		}
		return g
	}
	keyField := map[string]string{"device": "deviceMac", "gateway": "deviceMac", "client": "clientId"}
	for _, p := range modernReport[scope] {
		filters := []string{""}
		if p.filter != "" && len(targets) > 0 {
			filters = filters[:0]
			for _, t := range targets {
				filters = append(filters, fmt.Sprintf("%s.eq('%s')", keyField[p.filter], t))
			}
		}
		metrics := make([]string, 0, len(p.fields))
		for m := range p.fields {
			metrics = append(metrics, m)
		}
		sort.Strings(metrics)
		projection := "values(" + strings.Join(metrics, ",") + ")"
		if p.nested != nil {
			projection += ",nested(" + p.nested.Group + ")"
		}
		// A device can have several rows in one series (one per unit, say);
		// they're folded together so their counters add up.
		var keys []string
		rowsByKey := map[string][]any{}
		for _, f := range filters {
			rows, err := c.stats.series(ctx, client, site, p.schema, start, end, f, projection)
			if err != nil {
				return nil, err
			}
			for _, row := range rows {
				key := ""
				if p.filter != "" {
					key, _ = ojson.Get(row, keyField[p.filter]).(string)
				}
				if _, seen := rowsByKey[key]; !seen {
					keys = append(keys, key)
				}
				rowsByKey[key] = append(rowsByKey[key], row)
			}
		}
		for _, key := range keys {
			g := groupFor(key)
			g.parts = append(g.parts, foldSeries(rowsByKey[key], p.fields, p.nested, start, end, interval, loc))
		}
	}

	var out []any
	for _, g := range groups {
		var extra *Obj
		if k := scopeKey[scope]; k != "" {
			extra = ojson.New(k, g.key)
		}
		for _, r := range mergeBuckets(extra, g.parts...) {
			row := r.(*Obj)
			if scope == "site" {
				// The site report's traffic is its WAN traffic.
				rx, okRx := ojson.Num(row.Get("wan-rx_bytes"))
				tx, okTx := ojson.Num(row.Get("wan-tx_bytes"))
				if okRx && okTx {
					row.Set("rx_bytes", rx).Set("tx_bytes", tx).Set("bytes", rx+tx)
				}
			}
			out = append(out, tidyReportRow(row, keep, scopeKey[scope]))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return ojson.ToNumber(out[i].(*Obj).Get("time")) < ojson.ToNumber(out[j].(*Obj).Get("time"))
	})
	for _, r := range out {
		row := r.(*Obj)
		row.Set("time", unifi.IsoTime(row.Get("time")))
	}
	if out == nil {
		out = []any{}
	}
	res := ojson.New("source", statsSourceName, "interval", interval)
	if note != "" {
		res.Set("note", note)
	}
	return res.Set("from", unifi.IsoTime(start)).Set("to", unifi.IsoTime(end)).Set("rows", out), nil
}

// reportAttrsFilter checks attrs against the scope's fields and returns the
// set to keep (nil: everything).
func reportAttrsFilter(scope string, attrs []any) (map[string]bool, error) {
	if len(attrs) == 0 {
		return nil, nil
	}
	names := reportNames(scope)
	valid := map[string]bool{}
	for _, n := range names {
		valid[n] = true
	}
	keep := map[string]bool{}
	var unknown []string
	for _, v := range attrs {
		s := ojson.String(v)
		base := s
		if i := strings.IndexByte(s, '-'); i > 0 && scope == "ap" {
			base = s[i+1:]
		}
		switch {
		case s == "time":
		case valid[s] || valid[base]:
			keep[s] = true
		default:
			unknown = append(unknown, s)
		}
	}
	if len(unknown) > 0 {
		return nil, fmt.Errorf("Unknown attrs for scope %s on Network 11: %s. Available: %s", scope, strings.Join(unknown, ", "), strings.Join(names, ", "))
	}
	return keep, nil
}

// tidyReportRow keeps the requested fields and rounds averages to two decimals.
func tidyReportRow(row *Obj, keep map[string]bool, key string) *Obj {
	out := ojson.New()
	for _, k := range row.Keys() {
		v := row.Get(k)
		if keep != nil && k != "time" && k != key && !keep[k] {
			// AP band fields (na-num_sta) are kept when their base name is.
			i := strings.IndexByte(k, '-')
			if i < 0 || !keep[k[i+1:]] || key != "ap" {
				continue
			}
		}
		if f, ok := v.(float64); ok && k != "time" && f != math.Trunc(f) {
			v = math.Round(f*100) / 100
		}
		out.Set(k, v)
	}
	return out
}

// gatewayMac is the MAC of the site's gateway.
func gatewayMac(ctx context.Context, client *unifi.Client, site string) (string, error) {
	res, err := client.SiteGet(ctx, site, "stat/device", nil)
	if err != nil {
		return "", err
	}
	for _, d := range arr(res) {
		t := ojson.String(ojson.Get(d, "type"))
		if t == "ugw" || t == "udm" || t == "uxg" {
			if m, ok := ojson.Get(d, "mac").(string); ok {
				return unifi.NormalizeMac(m)
			}
		}
	}
	return "", errorf("No gateway found on this site, so there is no gateway report.")
}
