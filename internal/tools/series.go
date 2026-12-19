package tools

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

// Network 11 keeps time-series statistics in a new engine
// (/v2/api/stats/recent/series). A request names a period ending at `end`,
// and the period fixes the size of the points it returns: HOUR and DAY give
// 5-minute points, WEEK hourly points and MONTH 8-hour points aligned to UTC.
// These helpers fold those points into the buckets a tool asks for.

const hourMs = 3600000.0

var seriesPeriods = []struct {
	name string
	ms   float64
}{{"HOUR", hourMs}, {"DAY", 24 * hourMs}, {"WEEK", 7 * 24 * hourMs}, {"MONTH", 30 * 24 * hourMs}}

var errStatsWindow = errors.New("Network 11 keeps at most 30 days of detailed history; use hours ≤ 720")

// periodFor is the shortest series period that covers startMs..endMs.
func periodFor(startMs, endMs float64) (string, error) {
	for _, p := range seriesPeriods {
		if endMs-startMs <= p.ms {
			return p.name, nil
		}
	}
	return "", errStatsWindow
}

// bucketStart is the start of the bucket holding ts. 5-minute and hourly
// buckets align to the epoch; daily and monthly ones start at midnight in loc.
func bucketStart(ts float64, interval string, loc *time.Location) float64 {
	switch interval {
	case "daily", "monthly":
		t := time.UnixMilli(int64(ts)).In(loc)
		day := t.Day()
		if interval == "monthly" {
			day = 1
		}
		return float64(time.Date(t.Year(), t.Month(), day, 0, 0, 0, 0, loc).UnixMilli())
	case "5minutes":
		return ts - math.Mod(ts, 300000)
	case "8hours":
		return ts - math.Mod(ts, 8*hourMs)
	default:
		return ts - math.Mod(ts, hourMs)
	}
}

// reducerFor is how one metric's points combine into a coarser bucket, by
// the engine's naming: max* and distinct* take the largest point (distinct
// counts can't be added up), min* the smallest, avg* and mostCommon* a
// duration-weighted mean. Counters and durations add up: *Bytes, *Packets,
// *Count, *Failures, *Attempts, *Stalls, seconds (*S, such as uptimeS, about
// 300 per 5-minute point) and durationMs. The engine spreads counters across
// points as fractions, so byte and packet sums are rounded.
func reducerFor(metric string) func(vals, weights []float64) float64 {
	has := func(prefixes ...string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(metric, p) {
				return true
			}
		}
		return false
	}
	ends := func(suffixes ...string) bool {
		for _, x := range suffixes {
			if strings.HasSuffix(metric, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has("max", "distinct"):
		return func(vals, _ []float64) float64 {
			m := math.Inf(-1)
			for _, v := range vals {
				m = math.Max(m, v)
			}
			return m
		}
	case has("min"):
		return func(vals, _ []float64) float64 {
			m := math.Inf(1)
			for _, v := range vals {
				m = math.Min(m, v)
			}
			return m
		}
	case sums(metric):
		round := ends("Bytes", "Packets")
		return func(vals, _ []float64) float64 {
			sum := 0.0
			for _, v := range vals {
				sum += v
			}
			if round {
				return math.Round(sum)
			}
			return sum
		}
	default:
		return func(vals, weights []float64) float64 {
			sum, total := 0.0, 0.0
			for i, v := range vals {
				sum += v * weights[i]
				total += weights[i]
			}
			return sum / total
		}
	}
}

// sums reports whether a metric is a counter or duration that adds up across points.
func sums(metric string) bool {
	for _, p := range []string{"max", "distinct", "min", "avg", "mostCommon"} {
		if strings.HasPrefix(metric, p) {
			return false
		}
	}
	for _, x := range []string{"Bytes", "Packets", "Count", "Failures", "Attempts", "Stalls", "S", "durationMs", "DurationMs"} {
		if strings.HasSuffix(metric, x) {
			return true
		}
	}
	return false
}

// pointShare places a series point in the window [start, end): at is where
// it counts (its start, or the window's start for a point that began
// before it), share the fraction of the point inside the window, and
// weight its duration inside the window. ok is false for a point outside.
func pointShare(p any, start, end float64) (at, share, weight float64, ok bool) {
	ts, isNum := ojson.Num(ojson.Get(p, "timestamp"))
	if !isNum || ts >= end {
		return 0, 0, 0, false
	}
	dur, isNum := ojson.Num(ojson.Get(p, "duration"))
	if !isNum || dur <= 0 {
		if ts < start {
			return 0, 0, 0, false
		}
		return ts, 1, 1, true
	}
	if ts+dur <= start {
		return 0, 0, 0, false
	}
	at, share = ts, 1.0
	if ts < start {
		at, share = start, (ts+dur-start)/dur
	}
	return at, share, dur * share, true
}

// effectiveInterval is the bucket size a series period can fill: the
// engine returns 5-minute points for up to a day, hourly points for up to a
// week and 8-hour points beyond, so a finer interval is coarsened, with a
// note saying so.
func effectiveInterval(asked, period string) (string, string) {
	rank := map[string]int{"5minutes": 0, "hourly": 1, "8hours": 2, "daily": 3, "monthly": 4}
	floor := map[string]string{"HOUR": "5minutes", "DAY": "5minutes", "WEEK": "hourly", "MONTH": "8hours"}[period]
	if rank[asked] >= rank[floor] {
		return asked, ""
	}
	points := map[string]string{"hourly": "hourly points for windows up to a week", "8hours": "8-hour points for windows over a week"}[floor]
	return floor, fmt.Sprintf("The statistics engine keeps %s, so the buckets are %s rather than %s.", points, floor, asked)
}

// nestedGroup names a nested series group and the key that labels its
// entries, e.g. byRadioBand by radioBand. Its metrics are reported as
// <key value>-<name>, as the legacy AP report spells ng-num_sta.
type nestedGroup struct{ Group, Key string }

type samples struct {
	metric        string
	vals, weights []float64
}

// foldSeries folds the points of every row into buckets keyed by their
// start. fields maps series metrics to output names. A point that starts
// before startMs counts for the share of it inside the window.
func foldSeries(rows []any, fields map[string]string, nested *nestedGroup, startMs, endMs float64, interval string, loc *time.Location) map[float64]*Obj {
	metrics := make([]string, 0, len(fields))
	for m := range fields {
		metrics = append(metrics, m)
	}
	sort.Strings(metrics)

	collected := map[float64]map[string]*samples{}
	order := map[float64][]string{}
	add := func(bucket float64, name, metric string, v, w float64) {
		b := collected[bucket]
		if b == nil {
			b = map[string]*samples{}
			collected[bucket] = b
		}
		s := b[name]
		if s == nil {
			s = &samples{metric: metric}
			b[name] = s
			order[bucket] = append(order[bucket], name)
		}
		s.vals = append(s.vals, v)
		s.weights = append(s.weights, w)
	}
	for _, row := range rows {
		points, _ := ojson.Arr(ojson.Get(row, "series"))
		for _, p := range points {
			ts, share, w, ok := pointShare(p, startMs, endMs)
			if !ok {
				continue
			}
			scale := func(m string, v float64) float64 {
				if sums(m) {
					return v * share
				}
				return v
			}
			bucket := bucketStart(ts, interval, loc)
			for _, m := range metrics {
				if v, ok := ojson.Num(ojson.Get(p, m)); ok {
					add(bucket, fields[m], m, scale(m, v), w)
				}
			}
			if nested == nil {
				continue
			}
			entries, _ := ojson.Arr(ojson.Get(p, nested.Group))
			for _, e := range entries {
				key, ok := ojson.Get(e, nested.Key).(string)
				if !ok {
					continue
				}
				for _, m := range metrics {
					if v, ok := ojson.Num(ojson.Get(e, m)); ok {
						add(bucket, key+"-"+fields[m], m, scale(m, v), w)
					}
				}
			}
		}
	}

	out := make(map[float64]*Obj, len(collected))
	for bucket, b := range collected {
		o := ojson.New()
		for _, name := range order[bucket] {
			s := b[name]
			o.Set(name, reducerFor(s.metric)(s.vals, s.weights))
		}
		out[bucket] = o
	}
	return out
}

// mergeBuckets merges folded buckets from several series into rows ordered
// by time: {time, ...extra, ...values}. A row with rx_bytes and tx_bytes but
// no bytes gets their sum as bytes.
func mergeBuckets(extra *Obj, parts ...map[float64]*Obj) []any {
	merged := map[float64]*Obj{}
	for _, part := range parts {
		for bucket, values := range part {
			row := merged[bucket]
			if row == nil {
				row = ojson.New("time", bucket)
				if extra != nil {
					row.Assign(extra)
				}
				merged[bucket] = row
			}
			row.Assign(values)
		}
	}
	keys := make([]float64, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Float64s(keys)
	out := make([]any, len(keys))
	for i, k := range keys {
		row := merged[k]
		rx, okRx := ojson.Num(row.Get("rx_bytes"))
		tx, okTx := ojson.Num(row.Get("tx_bytes"))
		if okRx && okTx && ojson.IsUndefined(row.Get("bytes")) {
			row.Set("bytes", rx+tx)
		}
		out[i] = row
	}
	return out
}
