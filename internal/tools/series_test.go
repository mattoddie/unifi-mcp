package tools

import (
	"testing"
	"time"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

func TestPeriodFor(t *testing.T) {
	h := 3600000.0
	cases := []struct {
		hours float64
		want  string
	}{{0.25, "HOUR"}, {2, "DAY"}, {24, "DAY"}, {25, "WEEK"}, {168, "WEEK"}, {169, "MONTH"}, {720, "MONTH"}}
	for _, c := range cases {
		got, err := periodFor(0, c.hours*h)
		if err != nil || got != c.want {
			t.Errorf("periodFor(%vh) = %q, %v; want %q", c.hours, got, err, c.want)
		}
	}
	_, err := periodFor(0, 721*h)
	if err == nil {
		t.Fatal("721h: expected an error")
	}
	contains(t, "721h", err.Error(), "at most 30 days")
}

func ms(s string) float64 {
	tm, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return float64(tm.UnixMilli())
}

func TestBucketStartDST(t *testing.T) {
	london, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Fatal(err)
	}
	midnight25 := ms("2026-10-24T23:00:00Z")
	for _, ts := range []string{"2026-10-25T00:30:00Z", "2026-10-25T23:30:00Z"} {
		if got := bucketStart(ms(ts), "daily", london); got != midnight25 {
			t.Errorf("daily %s = %v, want %v", ts, got, midnight25)
		}
	}
	if got := bucketStart(ms("2026-10-26T00:30:00Z"), "daily", london); got != ms("2026-10-26T00:00:00Z") {
		t.Errorf("daily 26 Oct = %v", got)
	}
	if got := bucketStart(ms("2026-10-15T12:00:00Z"), "monthly", london); got != ms("2026-09-30T23:00:00Z") {
		t.Errorf("monthly = %v", got)
	}
	if got := bucketStart(1797706500000, "hourly", time.UTC); got != 1797703200000 {
		t.Errorf("hourly = %v", got)
	}
	if got := bucketStart(1797706500000, "5minutes", time.UTC); got != 1797706500000 {
		t.Errorf("5minutes = %v", got)
	}
}

func TestReducers(t *testing.T) {
	ones := []float64{1, 1}
	if got := reducerFor("rxBytes")([]float64{1.4, 2.4}, ones); got != 4 {
		t.Errorf("rxBytes = %v", got)
	}
	if got := reducerFor("distinctClientCount")([]float64{3, 5}, ones); got != 5 {
		t.Errorf("distinctClientCount = %v", got)
	}
	// Seconds within each point (uptimeS is about 300 per 5-minute point) add up.
	if got := reducerFor("uptimeS")([]float64{299, 301}, ones); got != 600 {
		t.Errorf("uptimeS = %v", got)
	}
	for metric, want := range map[string]float64{
		"roamCount": 8, "roamToCount": 8, "dhcpFailures": 8, "connectionAttempts": 8, "rxTcpStalls": 8,
		"durationMs": 8, "clientDurationMs": 8, // counts and durations add up
		"minLatencyMs": 3, "minAvailabilityPct": 3, // minimums
		"maxClientCount": 5, "distinctAuthClientCount": 5, // maximums
		"avgClientCount": 4, "avgLatencyMs": 4, // averages
	} {
		if got := reducerFor(metric)([]float64{3, 5}, ones); got != want {
			t.Errorf("%s = %v, want %v", metric, got, want)
		}
	}
	if got := reducerFor("avgCpuUtilizationPct")([]float64{10, 20}, []float64{300000, 900000}); got != 17.5 {
		t.Errorf("avgCpuUtilizationPct = %v", got)
	}
}

// wanBySiteRows is a trimmed copy of a real Network 11 response.
const wanBySiteRows = `[{"siteId":"site-uuid-1","series":[
 {"timestamp":1797706200000,"duration":300000,"rxBytes":356756007.26606035,"txBytes":8874039.086037884},
 {"timestamp":1797706500000,"duration":300000,"rxBytes":351427806.4058551,"txBytes":11980398.865586948},
 {"timestamp":1797706800000,"duration":300000,"rxBytes":415694363.7407537,"txBytes":13466225.944201779},
 {"timestamp":1797707100000,"duration":300000,"rxBytes":362081935.63681376,"txBytes":13729045.866469122}]}]`

func TestFoldSeries(t *testing.T) {
	rows, _ := ojson.Arr(js(wanBySiteRows))
	fields := map[string]string{"rxBytes": "wan-rx_bytes", "txBytes": "wan-tx_bytes"}
	// The first point starts before the window and is dropped.
	got := foldSeries(rows, fields, nil, 1797706500000, 1797710000000, "hourly", time.UTC)
	out := mergeBuckets(nil, got)
	eq(t, "hourly buckets", out, js(`[
	 {"time":1797703200000,"wan-rx_bytes":351427806,"wan-tx_bytes":11980399},
	 {"time":1797706800000,"wan-rx_bytes":777776299,"wan-tx_bytes":27195272}]`))
}

func TestFoldNested(t *testing.T) {
	rows, _ := ojson.Arr(js(`[{"series":[{"timestamp":1797706800000,"duration":300000,"distinctClientCount":6,
	 "byRadioBand":[{"radioBand":"na","distinctClientCount":4},{"radioBand":"ng","distinctClientCount":2}]}]}]`))
	got := foldSeries(rows, map[string]string{"distinctClientCount": "num_sta"}, &nestedGroup{Group: "byRadioBand", Key: "radioBand"},
		1797706800000, 1797710400000, "hourly", time.UTC)
	eq(t, "nested", mergeBuckets(ojson.New("ap", "x"), got), js(`[{"time":1797706800000,"ap":"x","num_sta":6,"na-num_sta":4,"ng-num_sta":2}]`))
}

func TestMergeBucketsAddsBytes(t *testing.T) {
	a := map[float64]*Obj{1: ojson.New("rx_bytes", 3.0)}
	b := map[float64]*Obj{1: ojson.New("tx_bytes", 4.0), 0: ojson.New("tx_bytes", 1.0)}
	eq(t, "merged", mergeBuckets(nil, a, b), js(`[{"time":0,"tx_bytes":1},{"time":1,"rx_bytes":3,"tx_bytes":4,"bytes":7}]`))
}

func TestBucketStart8Hours(t *testing.T) {
	if got := bucketStart(ms("2026-12-19T19:00:00Z"), "8hours", time.UTC); got != ms("2026-12-19T16:00:00Z") {
		t.Errorf("8hours = %v", got)
	}
}

func TestEffectiveInterval(t *testing.T) {
	cases := []struct{ asked, period, want string }{
		{"5minutes", "DAY", "5minutes"}, {"5minutes", "WEEK", "hourly"}, {"hourly", "WEEK", "hourly"},
		{"hourly", "MONTH", "8hours"}, {"5minutes", "MONTH", "8hours"}, {"daily", "MONTH", "daily"}, {"monthly", "MONTH", "monthly"},
	}
	for _, c := range cases {
		got, note := effectiveInterval(c.asked, c.period)
		if got != c.want {
			t.Errorf("effectiveInterval(%s, %s) = %s", c.asked, c.period, got)
		}
		if (got != c.asked) != (note != "") {
			t.Errorf("effectiveInterval(%s, %s): note %q", c.asked, c.period, note)
		}
	}
}

func TestFoldPartialFirstPoint(t *testing.T) {
	// An 8-hour point that starts 4 hours before the window counts for half.
	start := ms("2026-12-19T04:00:00Z")
	rows, _ := ojson.Arr(js(`[{"series":[{"timestamp":1797638400000,"duration":28800000,"rxBytes":80,"avgLatencyMs":10}]}]`))
	got := mergeBuckets(nil, foldSeries(rows, map[string]string{"rxBytes": "rx", "avgLatencyMs": "lat"}, nil, start, start+24*hourMs, "daily", time.UTC))
	eq(t, "rows", got, js(`[{"time":1797638400000,"rx":40,"lat":10}]`))
}
