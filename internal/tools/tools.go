// Package tools defines unifi-mcp's MCP tools and prompts.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattoddie/unifi-mcp/internal/config"
	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

// Obj is a JSON object.
type Obj = ojson.Obj

// U is undefined, for leaving a field out of an object.
var U = ojson.Undefined

// Gate is the setting a tool needs before it is registered.
type Gate int

const (
	Read   Gate = iota // always registered
	Write              // UNIFI_ALLOW_WRITES
	Delete             // UNIFI_ALLOW_WRITES and UNIFI_ALLOW_DELETES
)

func (g Gate) String() string {
	return [...]string{"read", "write", "delete"}[g]
}

// Context is shared by the tool definitions.
type Context struct {
	Server *mcp.Server
	Client *unifi.Client
	config.Tools
	// Registered records each registered tool in order, for the docs generator.
	Registered *[]Info
	// audit is the UNIFI_AUDIT_LOG writer, or nil.
	audit *auditLog
	// confirm signs the questions of tools that ask the user first (see confirm.go).
	confirm *confirmState
	// dpi caches the traffic identification names for unifi_get_dpi_stats.
	dpi *dpiCatalog
	// stats caches the Network 11 statistics engine lookups.
	stats *statsEngine
	// defs are the tools queued by add, registered by registerAll.
	defs []Def
	// willRegister names the tools registerAll registers, for Def.Hints.
	willRegister map[string]bool
}

// Info describes a registered tool.
type Info struct {
	Name    string
	Toolset string
	Gate    Gate
	// Schema is the tool's input schema, with its properties in order.
	Schema *ojson.Obj
}

// Def describes a tool.
type Def struct {
	Toolset     string
	Name        string
	Title       string
	Description string
	Gate        Gate
	// ReadOnly overrides the readOnlyHint annotation (defaults to Gate == Read).
	ReadOnly *bool
	// Destructive overrides the destructiveHint annotation (defaults to Gate == Delete).
	Destructive *bool
	// Idempotent overrides the idempotentHint annotation (see idempotent).
	Idempotent *bool
	// RevealsSecrets marks a tool whose purpose is to return a secret (such as
	// unifi_get_wifi_qr); it is only registered with UNIFI_ALLOW_SECRETS.
	RevealsSecrets bool
	// NeedsBackupDir marks a tool that saves files in UNIFI_BACKUP_DIR; it is
	// only registered when that is set.
	NeedsBackupDir bool
	// Hints are sentences appended to the description only when the tool
	// they name is registered too, so that a description never sends the
	// model to a tool the configuration leaves out (a write tool on a
	// read-only server, or a tool in a disabled toolset).
	Hints   []Hint
	Input   []Prop
	Handler func(ctx context.Context, a Args) (any, error)
	// Reads, for a tool that changes things, reports whether these arguments
	// only read (unifi_api_request with GET); such calls aren't audited.
	Reads func(a Args) bool
	// Confirm, for a tool that deletes something that can't easily be set up again, returns
	// the question the user must agree to first. It runs again on the answer, and a yes only
	// counts while the question is the same. It should refuse calls the handler would refuse,
	// so the user isn't asked about a change that can't happen. Dry runs never ask.
	Confirm func(ctx context.Context, a Args) (string, error)
}

// Hint is a sentence of a tool's description that names another tool.
type Hint struct {
	Tool string // the tool the sentence names
	Text string
}

// seeTool is a description sentence that names tool, kept only when tool is registered.
func seeTool(tool, text string) Hint { return Hint{tool, text} }

func boolPtr(b bool) *bool { return &b }

// readOnly is the tool's readOnlyHint: Gate == Read unless ReadOnly overrides it.
func (d Def) readOnly() bool {
	if d.ReadOnly != nil {
		return *d.ReadOnly
	}
	return d.Gate == Read
}

// idempotent is the tool's idempotentHint: repeating a call with the same
// arguments has no further effect. unifi_set_* and unifi_update_* tools set
// fields to the given values, so they are; save_* (creates without an id),
// actions and deletes aren't, unless Idempotent says otherwise.
func (d Def) idempotent() bool {
	if d.Idempotent != nil {
		return *d.Idempotent
	}
	return strings.HasPrefix(d.Name, "unifi_set_") || strings.HasPrefix(d.Name, "unifi_update_")
}

// site returns the site argument or the configured default.
func (c *Context) site(a Args) string {
	if s, ok := a.Get("site").(string); ok {
		return s
	}
	return c.Client.DefaultSite()
}

// enabled reports whether a tool's toolset and gate are enabled.
func (c *Context) enabled(d Def) bool {
	return c.Toolsets[d.Toolset] &&
		(d.Gate == Read || c.AllowWrites) &&
		(d.Gate != Delete || c.AllowDeletes) &&
		(!d.RevealsSecrets || c.AllowSecrets) &&
		(!d.NeedsBackupDir || c.BackupDir != "")
}

// includeSecrets reports whether a call asked for include_secrets and
// UNIFI_ALLOW_SECRETS permits it.
func (c *Context) includeSecrets(a Args) bool {
	return c.AllowSecrets && a.Truthy("include_secrets")
}

// add queues a tool for registerAll.
func (c *Context) add(d Def) { c.defs = append(c.defs, d) }

// registerAll registers the queued tools whose toolset and gate are enabled,
// in order. It runs once every tool is known, so that descriptions can
// mention other tools only when they are registered (Def.Hints).
func (c *Context) registerAll() {
	c.willRegister = map[string]bool{}
	for _, d := range c.defs {
		if c.enabled(d) {
			c.willRegister[d.Name] = true
		}
	}
	for _, d := range c.defs {
		c.register(d)
	}
	c.defs = nil
}

// register registers a tool if its toolset and gate are enabled.
func (c *Context) register(d Def) {
	if !c.enabled(d) {
		return
	}
	// Tools that change things get dry_run and the audit log here, around the runner.
	var guard *writeGuard
	if d.Confirm != nil {
		d.Input = append(append([]Prop{}, d.Input...), confirmProp)
	}
	if !d.readOnly() {
		guard = c.guardWrites(&d)
	}
	tool, run, schema := c.build(d)
	c.Server.AddTool(tool, handler(guard.wrap(run)))
	if c.Registered != nil {
		*c.Registered = append(*c.Registered, Info{Name: d.Name, Toolset: d.Toolset, Gate: d.Gate, Schema: schema})
	}
}

// runner runs a tool call, validating its arguments first.
type runner func(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult

func handler(run runner) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return run(ctx, req), nil
	}
}

// withoutSecretsArg returns the props without include_secrets.
func withoutSecretsArg(ps []Prop) []Prop {
	out := make([]Prop, 0, len(ps))
	for _, p := range ps {
		if p.Name != "include_secrets" {
			out = append(out, p)
		}
	}
	return out
}

// build makes the MCP tool (annotations and input schema) and its runner.
// Without UNIFI_ALLOW_SECRETS it drops include_secrets from every tool's input,
// so no tool can offer it by accident and calls that send it have it dropped.
func (c *Context) build(d Def) (*mcp.Tool, runner, *ojson.Obj) {
	if !c.AllowSecrets {
		d.Input = withoutSecretsArg(d.Input)
	}
	readOnly := d.readOnly()
	ann := &mcp.ToolAnnotations{Title: d.Title, ReadOnlyHint: readOnly, OpenWorldHint: boolPtr(false)}
	if !readOnly {
		ann.IdempotentHint = d.idempotent()
		ann.DestructiveHint = boolPtr(d.Gate == Delete)
		if d.Destructive != nil {
			ann.DestructiveHint = d.Destructive
		}
	}
	schema := inputSchema(d.Input)
	raw, _ := ojson.Stringify(schema)
	tool := &mcp.Tool{Name: d.Name, Title: d.Title, Description: c.describe(d), Annotations: ann, InputSchema: json.RawMessage(raw)}
	input := Object(d.Input...)
	run := func(ctx context.Context, req *mcp.CallToolRequest) *mcp.CallToolResult {
		raw := req.Params.Arguments
		var args any = ojson.New()
		if len(raw) > 0 && strings.TrimSpace(string(raw)) != "null" {
			parsed, err := ojson.Parse(raw)
			if err != nil {
				return fail("MCP error -32602: Input validation error: Invalid arguments for tool " + d.Name + ": " + err.Error())
			}
			args = parsed
		}
		var issues []issue
		parsed := input.parse(args, nil, &issues)
		if len(issues) > 0 {
			msgs := make([]string, len(issues))
			for i, is := range issues {
				msgs[i] = is.String()
			}
			return fail("MCP error -32602: Input validation error: Invalid arguments for tool " + d.Name + ": " + strings.Join(msgs, "\n"))
		}
		obj, _ := parsed.(*Obj)
		if d.Confirm != nil && obj.Get("dry_run") != true {
			if res := c.confirmStep(ctx, d, req, Args{obj}); res != nil {
				return res
			}
		}
		out, err := d.Handler(ctx, Args{obj})
		if err != nil {
			return fail("Error: " + err.Error())
		}
		return ok(out)
	}
	return tool, run, schema
}

// describe is the tool's description with the hints whose tools are registered.
func (c *Context) describe(d Def) string {
	desc := d.Description
	if d.Confirm != nil {
		desc += confirmDescription
	}
	for _, h := range d.Hints {
		if c.willRegister[h.Tool] {
			desc += " " + h.Text
		}
	}
	return desc
}

// MaxOutputBytes caps the text a tool returns, so one huge response (a raw API call,
// or a list on a very large site) can't flood the model's context.
const MaxOutputBytes = 256 << 10

func ok(data any) *mcp.CallToolResult {
	text := ojson.StringifyIndent(data)
	if len(text) > MaxOutputBytes {
		if fitted, fits := fitListItems(data); fits {
			text = fitted
		}
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: truncateOutput(text)}}}
}

// fitListItems shortens a {total, returned, items} list result to as many items as
// fit in MaxOutputBytes, so the output stays valid JSON instead of being cut off
// mid-item. It reports false for any other result.
func fitListItems(data any) (string, bool) {
	res, isObj := data.(*ojson.Obj)
	if !isObj || res.Get("returned") == nil {
		return "", false
	}
	items, isArr := ojson.Arr(res.Get("items"))
	if !isArr {
		return "", false
	}
	render := func(n int) string {
		out := ojson.New()
		for _, k := range res.Keys() {
			out.Set(k, res.Get(k))
		}
		out.Set("returned", n)
		out.Set("items", items[:n])
		out.Set("truncated", fmt.Sprintf("Only the first %d of %d items fit in the output limit. Narrow the request, for example with search, fields, a filter or a lower limit.", n, len(items)))
		return ojson.StringifyIndent(out)
	}
	// The largest n whose rendering fits (rendered size grows with n).
	lo, hi := 0, len(items)
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if len(render(mid)) <= MaxOutputBytes {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	text := render(lo)
	return text, len(text) <= MaxOutputBytes
}

// truncateOutput cuts text longer than MaxOutputBytes at a character boundary and says so.
func truncateOutput(text string) string {
	if len(text) <= MaxOutputBytes {
		return text
	}
	cut := MaxOutputBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + fmt.Sprintf("\n\n[Output truncated: the result is %d bytes, more than the %d-byte limit. Narrow the request, for example with search, fields, a filter, a limit or a specific id.]", len(text), MaxOutputBytes)
}

func fail(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: true}
}

// Args are a tool's validated arguments.
type Args struct{ o *Obj }

// Get returns an argument, or Undefined when it wasn't given.
func (a Args) Get(k string) any { return a.o.Get(k) }

// Has reports whether an argument was given (it may be null).
func (a Args) Has(k string) bool { return a.o.Has(k) }

// Str returns a string argument ("" when not given).
func (a Args) Str(k string) string {
	s, _ := a.o.Get(k).(string)
	return s
}

// Truthy is the argument's JavaScript truthiness.
func (a Args) Truthy(k string) bool { return ojson.Truthy(a.o.Get(k)) }

// Num returns a number argument.
func (a Args) Num(k string) (float64, bool) { return ojson.Num(a.o.Get(k)) }

// NumOr returns a number argument, or fallback when it wasn't given.
func (a Args) NumOr(k string, fallback float64) float64 {
	if f, ok := ojson.Num(a.o.Get(k)); ok {
		return f
	}
	return fallback
}

// Arr returns an array argument (nil when not given).
func (a Args) Arr(k string) []any {
	arr, _ := ojson.Arr(a.o.Get(k))
	return arr
}

// Obj returns an object argument (nil when not given or null).
func (a Args) Obj(k string) *Obj {
	o, _ := ojson.AsObj(a.o.Get(k))
	return o
}

// errorf builds a plain error.
func errorf(msg string) error { return errors.New(msg) }

// httpStatus is the HTTP status of a controller error, or 0 when there was no response.
func httpStatus(err error) int {
	var e *unifi.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// mac normalises a MAC address argument.
func mac(v any) (string, error) {
	s, _ := v.(string)
	return unifi.NormalizeMac(s)
}

// checkIPs refuses values that aren't IP addresses, so a typo gets a clear error
// here instead of a vague one from the controller (or a misconfigured device).
// Missing and empty values are skipped. v4 requires IPv4. Each pair is name, value.
func checkIPs(v4 bool, pairs ...any) error {
	for i := 0; i+1 < len(pairs); i += 2 {
		name, _ := pairs[i].(string)
		values := []any{pairs[i+1]}
		if list, isList := ojson.Arr(pairs[i+1]); isList {
			values = list
		}
		for _, v := range values {
			s, isStr := v.(string)
			if !isStr || s == "" {
				continue
			}
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return fmt.Errorf("%s must be an IP address, got %q", name, s)
			}
			if v4 && !ip.Is4() {
				return fmt.Errorf("%s must be an IPv4 address, got %q", name, s)
			}
		}
	}
	return nil
}

// macs normalises a list of MAC addresses.
func macs(list []any) ([]any, error) {
	out := make([]any, len(list))
	for i, m := range list {
		n, err := mac(m)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

// list returns v as an array of objects; non-objects are kept as nil entries skipped by callers.
func objs(v any) []*Obj {
	arr, _ := ojson.Arr(v)
	out := make([]*Obj, 0, len(arr))
	for _, e := range arr {
		if o, ok := ojson.AsObj(e); ok {
			out = append(out, o)
		} else {
			out = append(out, ojson.New())
		}
	}
	return out
}

// arr returns v as an array, or an empty one.
func arr(v any) []any {
	a, _ := ojson.Arr(v)
	if a == nil {
		return []any{}
	}
	return a
}

// mapObjs maps f over v's elements (treated as objects).
func mapObjs(v any, f func(*Obj) any) []any {
	list := objs(v)
	out := make([]any, len(list))
	for i, o := range list {
		out[i] = f(o)
	}
	return out
}
