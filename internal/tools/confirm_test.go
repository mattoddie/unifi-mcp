package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattoddie/unifi-mcp/internal/config"
	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

// confirmFixture is an MCP session with one confirmed test tool, "test_change".
type confirmFixture struct {
	session *mcp.ClientSession
	confirm *confirmState
	context *Context
	mu      sync.Mutex
	ran     int      // times the tool's handler ran
	asked   []string // elicitation messages the client was shown
	version int      // the record the question describes; a test can change it between rounds
	onAsk   func()   // runs after each question, while the user "thinks"
}

// newConfirmFixture connects a client that answers every question with answer (nil: the
// client has no elicitation support).
func newConfirmFixture(t *testing.T, answer *mcp.ElicitResult, auditLog ...string) *confirmFixture {
	t.Helper()
	return newConfirmFixtureVersion(t, "", answer, auditLog...)
}

// newConfirmFixtureVersion is newConfirmFixture with a client on the given protocol
// version ("": the latest).
func newConfirmFixtureVersion(t *testing.T, version string, answer *mcp.ElicitResult, auditLog ...string) *confirmFixture {
	t.Helper()
	f := &confirmFixture{}
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	opts := config.Tools{AllowWrites: true, Toolsets: map[string]bool{"test": true}}
	c := &Context{Server: s, Tools: opts, confirm: newConfirmState()}
	if len(auditLog) > 0 {
		c.audit = newAuditLog(auditLog[0])
	}
	c.add(Def{Toolset: "test", Name: "test_change", Title: "Change record", Gate: Write,
		Input: props(P("id", Int().D("Record ID")), P("note", Str().Opt().D("Not in the question"))),
		Confirm: func(_ context.Context, a Args) (string, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			id := ojson.String(a.Get("id"))
			if f.version > 0 {
				return "Change record " + id + ", version " + jsonString(f.version) + "?", nil
			}
			return "Change record " + id + "?", nil
		},
		Handler: func(_ context.Context, a Args) (any, error) {
			f.mu.Lock()
			f.ran++
			f.mu.Unlock()
			return ojson.New("changed", a.Get("id")), nil
		}})
	c.registerAll()
	st, ct := mcp.NewInMemoryTransports()
	ctx := context.Background()
	if _, err := s.Connect(ctx, st, nil); err != nil {
		t.Fatal(err)
	}
	var copts *mcp.ClientOptions
	if answer != nil {
		copts = &mcp.ClientOptions{ElicitationHandler: func(_ context.Context, req *mcp.ElicitRequest) (*mcp.ElicitResult, error) {
			f.mu.Lock()
			f.asked = append(f.asked, req.Params.Message)
			onAsk := f.onAsk
			f.mu.Unlock()
			if onAsk != nil {
				onAsk()
			}
			return answer, nil
		}}
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, copts).Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	f.session, f.confirm, f.context = session, c.confirm, c
	return f
}

func jsonString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (f *confirmFixture) call(t *testing.T, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	res, err := f.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_change", Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			_ = json.Unmarshal([]byte(tc.Text), &out)
		}
	}
	return res, out
}

func (f *confirmFixture) text(res *mcp.CallToolResult) string {
	if len(res.Content) == 0 {
		return ""
	}
	tc, _ := res.Content[0].(*mcp.TextContent)
	if tc == nil {
		return ""
	}
	return tc.Text
}

func accept(confirm bool) *mcp.ElicitResult {
	return &mcp.ElicitResult{Action: "accept", Content: map[string]any{"confirm": confirm}}
}

func TestConfirmAccept(t *testing.T) {
	f := newConfirmFixture(t, accept(true))
	res, out := f.call(t, map[string]any{"id": 7})
	if res.IsError {
		t.Fatalf("error: %s", f.text(res))
	}
	if f.ran != 1 {
		t.Fatalf("handler ran %d times, want 1", f.ran)
	}
	if len(f.asked) != 1 || f.asked[0] != "Change record 7?" {
		t.Fatalf("asked %q", f.asked)
	}
	if out["changed"] != float64(7) {
		t.Fatalf("result %v", out)
	}
}

func TestConfirmDecline(t *testing.T) {
	for _, action := range []string{"decline", "cancel"} {
		t.Run(action, func(t *testing.T) {
			f := newConfirmFixture(t, &mcp.ElicitResult{Action: action})
			res, out := f.call(t, map[string]any{"id": 7})
			if res.IsError {
				t.Fatalf("error: %s", f.text(res))
			}
			if f.ran != 0 {
				t.Fatal("handler ran after the user said no")
			}
			if out["user_answer"] != action || out["done"] != false {
				t.Fatalf("result %v", out)
			}
		})
	}
}

func TestConfirmAcceptUnticked(t *testing.T) {
	f := newConfirmFixture(t, accept(false))
	_, out := f.call(t, map[string]any{"id": 7})
	if f.ran != 0 {
		t.Fatal("handler ran without the box ticked")
	}
	if out["user_answer"] != "decline" {
		t.Fatalf("result %v", out)
	}
}

func TestConfirmDryRunSkipsQuestion(t *testing.T) {
	f := newConfirmFixture(t, accept(true))
	res, _ := f.call(t, map[string]any{"id": 7, "dry_run": true})
	if res.IsError {
		t.Fatalf("error: %s", f.text(res))
	}
	if len(f.asked) != 0 {
		t.Fatalf("asked %q in a dry run", f.asked)
	}
}

func TestConfirmNoElicitationNeedsArg(t *testing.T) {
	f := newConfirmFixture(t, nil)
	res, _ := f.call(t, map[string]any{"id": 7})
	if !res.IsError || !strings.Contains(f.text(res), "confirm: true only once they agree: Change record 7?") {
		t.Fatalf("want an error with the question, asking for confirm: true, got %q", f.text(res))
	}
	if f.ran != 0 {
		t.Fatal("handler ran without confirmation")
	}
	res, _ = f.call(t, map[string]any{"id": 7, "confirm": true})
	if res.IsError || f.ran != 1 {
		t.Fatalf("with confirm: true: ran %d, %q", f.ran, f.text(res))
	}
}

func TestConfirmArgDoesNotSkipQuestion(t *testing.T) {
	f := newConfirmFixture(t, &mcp.ElicitResult{Action: "decline"})
	f.call(t, map[string]any{"id": 7, "confirm": true})
	if len(f.asked) != 1 || f.ran != 0 {
		t.Fatalf("asked %d times, ran %d: confirm: true must not skip the question", len(f.asked), f.ran)
	}
}

func TestConfirmStatelessLegacyCannotAsk(t *testing.T) {
	form := &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{}}
	urlOnly := &mcp.ClientCapabilities{Elicitation: &mcp.ElicitationCapabilities{URL: &mcp.URLElicitationCapabilities{}}}
	for _, tc := range []struct {
		name      string
		caps      *mcp.ClientCapabilities
		version   string
		stateless bool
		want      bool
	}{
		{"stdio legacy", form, "2025-11-25", false, true},
		{"http legacy", form, "2025-11-25", true, false},
		{"http current", form, "2026-07-28", true, true},
		{"no capability", &mcp.ClientCapabilities{}, "2026-07-28", false, false},
		{"nil capabilities", nil, "2026-07-28", false, false},
		{"url only", urlOnly, "2026-07-28", false, false},
		{"unknown version over http", form, "", true, false},
	} {
		if got := elicitAvailable(tc.caps, tc.version, tc.stateless); got != tc.want {
			t.Errorf("%s: elicitAvailable = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestConfirmStateBoundToCallAndQuestion(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	args, q := []byte(`{"id":1}`), digest("Delete network 1?")
	for _, tc := range []struct {
		name         string
		tool         string
		args, digest []byte
		want         bool
	}{
		{"matching call", "unifi_delete_wlan", args, q, true},
		{"other arguments", "unifi_delete_wlan", []byte(`{"id":2}`), q, false},
		{"another tool", "unifi_delete_vpn", args, q, false},
		{"other question", "unifi_delete_wlan", args, digest("Delete network 1 now?"), false},
	} {
		state := s.sign("unifi_delete_wlan", args, q, now)
		if got := s.redeem(state, tc.tool, tc.args, tc.digest, now); got != tc.want {
			t.Errorf("%s: redeem = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestConfirmStateSingleUse(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	state := s.sign("t", nil, nil, now)
	if !s.redeem(state, "t", nil, nil, now) {
		t.Fatal("first use refused")
	}
	if s.redeem(state, "t", nil, nil, now) {
		t.Fatal("the same answer was accepted twice")
	}
	if !s.redeem(s.sign("t", nil, nil, now), "t", nil, nil, now) {
		t.Fatal("a new question for the same call was refused")
	}
}

func TestConfirmStateForgetsExpired(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	s.redeem(s.sign("t", nil, nil, now), "t", nil, nil, now)
	later := now.Add(11 * time.Minute)
	s.redeem(s.sign("t", nil, nil, later), "t", nil, nil, later)
	if len(s.used) != 1 {
		t.Fatalf("%d used states kept, want only the unexpired one", len(s.used))
	}
}

func TestConfirmForgedState(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	args := []byte(`{"id":1}`)
	state := s.sign("t", args, nil, now)
	_, sum, _ := strings.Cut(state, ".")
	for _, forged := range []string{"", "x", state + "A", strings.Replace(state, ".", ".A", 1), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA." + sum, newConfirmState().sign("t", args, nil, now)} {
		if s.redeem(forged, "t", args, nil, now) {
			t.Errorf("forged state %q accepted", forged)
		}
	}
}

func TestConfirmExpiredState(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	if !s.redeem(s.sign("t", nil, nil, now), "t", nil, nil, now.Add(9*time.Minute)) {
		t.Fatal("refused within 10 minutes")
	}
	if s.redeem(s.sign("t", nil, nil, now), "t", nil, nil, now.Add(11*time.Minute)) {
		t.Fatal("accepted after 10 minutes")
	}
}

func TestConfirmAsksAgainWhenQuestionChanges(t *testing.T) {
	f := newConfirmFixture(t, accept(true))
	changed := false
	f.onAsk = func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		if !changed { // someone edits the record while the user reads the first question
			changed = true
			f.version++
		}
	}
	res, _ := f.call(t, map[string]any{"id": 7})
	if res.IsError {
		t.Fatalf("error: %s", f.text(res))
	}
	if len(f.asked) != 2 || f.ran != 1 {
		t.Fatalf("asked %d times, ran %d: want a second question about the changed record, then one change", len(f.asked), f.ran)
	}
}

func TestLowerFirst(t *testing.T) {
	for in, want := range map[string]string{"Delete a network": "delete a network", "": "", "Émettre": "émettre", "unifi_x": "unifi_x"} {
		if got := lowerFirst(in); got != want {
			t.Errorf("lowerFirst(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCanonicalArgsIgnoresConfirmAndDryRun(t *testing.T) {
	a := canonicalArgs(Args{js(`{"b":1,"a":2,"confirm":true}`).(*Obj)})
	b := canonicalArgs(Args{js(`{"a":2,"dry_run":false,"b":1}`).(*Obj)})
	if string(a) != string(b) {
		t.Fatalf("%s != %s", a, b)
	}
}

func TestConfirmAuditsQuestion(t *testing.T) {
	want := []string{`"outcome":"asked_user"`, `"outcome":"declined"`}
	for _, version := range []string{"", "2025-11-25"} {
		path := filepath.Join(t.TempDir(), "audit.log")
		f := newConfirmFixtureVersion(t, version, &mcp.ElicitResult{Action: "decline"}, path)
		f.call(t, map[string]any{"id": 7})
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		if len(lines) != len(want) {
			t.Fatalf("version %q audit log:\n%s", version, b)
		}
		for i, w := range want {
			if !strings.Contains(lines[i], w) {
				t.Fatalf("version %q audit log:\n%s", version, b)
			}
		}
	}
}

func TestConfirmAuditsWhoConfirmed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer *mcp.ElicitResult // nil: the client can't ask
		args   map[string]any
		want   string
	}{
		{"user", accept(true), map[string]any{"id": 7}, `"confirmed_by":"user"`},
		{"argument", nil, map[string]any{"id": 7, "confirm": true}, `"confirmed_by":"argument"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.log")
			f := newConfirmFixture(t, tc.answer, path)
			f.call(t, tc.args)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(b)), "\n")
			last := lines[len(lines)-1]
			if !strings.Contains(last, `"outcome":"ok"`) || !strings.Contains(last, tc.want) {
				t.Fatalf("audit log:\n%s", b)
			}
		})
	}
}

// Clients on protocol versions before 2026-07-28 get an elicitation/create request instead
// of a multi round-trip result.
func TestConfirmLegacyProtocol(t *testing.T) {
	for _, version := range []string{"2025-11-25", "2025-06-18"} {
		for _, tc := range []struct {
			answer *mcp.ElicitResult
			ran    int
		}{{accept(true), 1}, {&mcp.ElicitResult{Action: "decline"}, 0}} {
			t.Run(version+" "+tc.answer.Action, func(t *testing.T) {
				f := newConfirmFixtureVersion(t, version, tc.answer)
				if got := f.session.InitializeResult().ProtocolVersion; got != version {
					t.Fatalf("negotiated %s, want %s", got, version)
				}
				res, _ := f.call(t, map[string]any{"id": 7})
				if res.IsError || len(f.asked) != 1 || f.ran != tc.ran {
					t.Fatalf("asked %d times, ran %d (want %d): %s", len(f.asked), f.ran, tc.ran, f.text(res))
				}
			})
		}
	}
}

// An accept sent without having been asked must lead to the question, not the change.
func TestConfirmUnaskedAnswerIsAsked(t *testing.T) {
	f := newConfirmFixture(t, &mcp.ElicitResult{Action: "decline"})
	for _, state := range []string{"", "forged.state"} {
		f.asked = nil
		_, err := f.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_change", Arguments: map[string]any{"id": 7},
			InputResponses: mcp.InputResponseMap{confirmKey: accept(true)}, RequestState: state})
		if err != nil {
			t.Fatal(err)
		}
		if len(f.asked) != 1 || f.ran != 0 {
			t.Fatalf("state %q: asked %d times, ran %d", state, len(f.asked), f.ran)
		}
	}
}

// A yes covers the arguments and the tool it was given for, even what the question doesn't mention.
func TestConfirmAnswerBoundToCall(t *testing.T) {
	agreed := canonicalArgs(Args{js(`{"id":7,"note":"agreed"}`).(*Obj)})
	for _, tc := range []struct {
		name, tool, note string
		ran              int
	}{
		{"same call", "test_change", "agreed", 1},
		{"other arguments", "test_change", "changed", 0},
		{"another tool's answer", "test_other", "agreed", 0},
	} {
		f := newConfirmFixture(t, &mcp.ElicitResult{Action: "decline"})
		_, err := f.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "test_change", Arguments: map[string]any{"id": 7, "note": tc.note},
			InputResponses: mcp.InputResponseMap{confirmKey: accept(true)}, RequestState: f.confirm.sign(tc.tool, agreed, digest("Change record 7?"), time.Now())})
		if err != nil {
			t.Fatal(err)
		}
		if f.ran != tc.ran || len(f.asked) != 1-tc.ran {
			t.Errorf("%s: ran %d, asked %d times", tc.name, f.ran, len(f.asked))
		}
	}
}

// An older client over stateless HTTP isn't asked, even if it says it can be.
func TestConfirmUsesStatelessSetting(t *testing.T) {
	f := newConfirmFixtureVersion(t, "2025-11-25", accept(true))
	f.context.StatelessHTTP = true
	res, _ := f.call(t, map[string]any{"id": 7})
	if !res.IsError || len(f.asked) != 0 || f.ran != 0 {
		t.Fatalf("asked %q, ran %d: %s", f.asked, f.ran, f.text(res))
	}
}

// One answer sent many times at once acts once.
func TestConfirmStateSingleUseConcurrently(t *testing.T) {
	s := newConfirmState()
	now := time.Now()
	for i := range 1000 { // other answers, so that the calls overlap
		s.used[strconv.Itoa(i)] = now.Add(time.Hour).Unix()
	}
	for range 50 {
		state := s.sign("t", nil, nil, now)
		var redeemed atomic.Int32
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				<-start
				if s.redeem(state, "t", nil, nil, now) {
					redeemed.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		if n := redeemed.Load(); n != 1 {
			t.Fatalf("redeemed %d times", n)
		}
	}
}

func TestQuotedCutsLongNames(t *testing.T) {
	if got, want := quoted(strings.Repeat("é", 101)), `"`+strings.Repeat("é", 100)+`…"`; got != want {
		t.Errorf("quoted = %s", got)
	}
}
