package tools

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

// Which statistics engine a controller keeps its history in. Network 11's
// engine (MODERN) answers /v2/api/stats/*, and the classic stat/report
// endpoints return nothing there.
const (
	statsModern  = "MODERN"
	statsLegacy  = "LEGACY"
	statsUnknown = ""

	statsSourceName = "Network 11 statistics engine"
	statsCacheMs    = hourMs
)

var errStatsForbidden = errors.New("This controller keeps statistics in the Network 11 statistics engine, and the account can't read /v2/api/stats (HTTP 403). Use an account with the Full Admin role.")

type statsCached struct {
	value   any
	expires float64
}

// statsEngine caches what the statistics tools look up on every call: the
// engine in use, each site's engine ID and each site's time zone.
type statsEngine struct {
	mu    sync.Mutex
	cache map[string]statsCached
}

func newStatsEngine() *statsEngine { return &statsEngine{cache: map[string]statsCached{}} }

func (e *statsEngine) get(key string) (any, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.cache[key]
	if !ok || nowMs() >= c.expires {
		return nil, false
	}
	return c.value, true
}

func (e *statsEngine) put(key string, v any) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.cache[key] = statsCached{v, nowMs() + statsCacheMs}
}

// source is statsModern, statsLegacy, or statsUnknown when the probe failed
// for another reason (not cached, so the next call probes again). Only a
// permission refusal is an error.
func (e *statsEngine) source(ctx context.Context, client *unifi.Client) (string, error) {
	if v, ok := e.get("source"); ok {
		return v.(string), nil
	}
	res, err := client.StatsGet(ctx, "source", nil)
	switch status := httpStatus(err); {
	case err == nil:
		src := statsLegacy
		if s, ok := res.(string); ok && s == statsModern {
			src = statsModern
		}
		e.put("source", src)
		return src, nil
	case status == 404:
		e.put("source", statsLegacy)
		return statsLegacy, nil
	case status == 403:
		return "", errStatsForbidden
	default:
		return statsUnknown, nil
	}
}

// siteID is the statistics engine's ID for a site, from the site's self record.
func (e *statsEngine) siteID(ctx context.Context, client *unifi.Client, site string) (string, error) {
	key := "site:" + site
	if v, ok := e.get(key); ok {
		return v.(string), nil
	}
	res, err := client.SiteGet(ctx, site, "self", nil)
	if err != nil {
		return "", err
	}
	id, _ := ojson.Get(first(res), "site_id").(string)
	if id == "" {
		return "", fmt.Errorf("Could not tell which statistics belong to site %s: the controller sent no site_id", site)
	}
	e.put(key, id)
	return id, nil
}

// location is the site's time zone, where daily buckets begin. Any failure
// gives UTC, uncached.
func (e *statsEngine) location(ctx context.Context, client *unifi.Client, site string) *time.Location {
	key := "tz:" + site
	if v, ok := e.get(key); ok {
		return v.(*time.Location)
	}
	res, err := client.SiteGet(ctx, site, "stat/sysinfo", nil)
	if err != nil {
		return time.UTC
	}
	name, _ := ojson.Get(first(res), "timezone").(string)
	loc, err := time.LoadLocation(name)
	if name == "" || err != nil {
		return time.UTC
	}
	e.put(key, loc)
	return loc
}

// series reads one schema's series for startMs..endMs and keeps this site's
// rows (the engine answers for every site on the controller).
func (e *statsEngine) series(ctx context.Context, client *unifi.Client, site, schema string, startMs, endMs float64, filter, projection string) ([]any, error) {
	period, err := periodFor(startMs, endMs)
	if err != nil {
		return nil, err
	}
	q := []unifi.Param{{Key: "schema", Value: schema}, {Key: "period", Value: period}, {Key: "end", Value: fmt.Sprintf("%.0f", endMs)}}
	if projection != "" {
		q = append(q, unifi.Param{Key: "projection", Value: projection})
	}
	if filter != "" {
		q = append(q, unifi.Param{Key: "filter", Value: filter})
	}
	res, err := client.StatsGet(ctx, "recent/series", q)
	if httpStatus(err) == 403 {
		return nil, errStatsForbidden
	}
	if err != nil {
		return nil, err
	}
	rows := arr(res)
	if len(rows) == 0 {
		return rows, nil
	}
	id, err := e.siteID(ctx, client, site)
	if err != nil {
		return nil, err
	}
	out := rows[:0:0]
	for _, r := range rows {
		if ojson.Get(r, "siteId") == id {
			out = append(out, r)
		}
	}
	return out, nil
}
