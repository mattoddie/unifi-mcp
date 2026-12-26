package unifi

// Redaction: what is hidden from tool output, dry-run previews and the audit log.

import (
	"regexp"
	"strings"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
)

const hidden = "[redacted]"

// secretField matches field names that hold secrets even without the
// controller's x_ prefix: SNMP communities, RADIUS/PPPoE/DDNS passwords,
// WireGuard private keys, OpenVPN configuration files, API tokens and so on.
// Objects nested under other names (e.g. private_preshared_keys[].password)
// are caught by recursion.
var secretField = regexp.MustCompile(`(?i)password|passphrase|passwd|secret|token|private[_-]?key|pre[_-]?shared[_-]?key$|api[_-]?key$|_key$|configuration_file|config_file|^openvpn_configuration$|^x_|^pass$|^psk$|^community$|^(proxy-)?authorization$`)

// notSecret lists names that match secretField but are identifiers, not secrets.
var notSecret = map[string]bool{"zone_key": true}

// publicKeys is the site's list of SSH public keys, which is saved whole: hiding any of it would
// make it impossible to add one.
const publicKeys = "x_ssh_keys"

func isSecretField(name string) bool {
	return secretField.MatchString(name) && !notSecret[name]
}

func isWebhookField(name string) bool { return strings.Contains(strings.ToLower(name), "webhook") }

// urlKind is what a URL is for, which says where its secrets are.
type urlKind int

const (
	urlDefault  urlKind = iota // any query value may be one, such as a dynamic DNS server's
	urlWebhook                 // the path is one
	urlRedirect                // a page guests are sent to: only parameters named like secrets
)

// kindOf is the kind of the URLs under a field called name, inside one of the kind outer.
func kindOf(name string, outer urlKind) urlKind {
	switch {
	case isWebhookField(name):
		return urlWebhook
	case name == "redirect_url":
		return urlRedirect
	}
	return outer
}

// HasRedacted reports whether v contains a value that RedactSecrets hid.
func HasRedacted(v any) bool {
	s, _ := ojson.Stringify(v)
	return strings.Contains(s, hidden)
}

// keyMaterial matches the values of a field called just "key" that are keys:
// SSH and PEM keys, padded base64 (WireGuard) and long hex. The name is also
// used for site settings (mgmt), events (EVT_AP_Connected) and IDs (24 hex digits), which stay visible.
var keyMaterial = regexp.MustCompile(`^(ssh-|ecdsa-|-----BEGIN )|^[A-Za-z0-9+/_-]{20,}={1,2}$|^[0-9a-fA-F]{32,}$`)

// RedactSecrets strips secret fields (x_passphrase, x_password, community, private_key, ...) from
// arbitrary values, whatever their type; only booleans, null and empty values stay visible. Inside
// other strings it hides credentials in URLs, and secret fields in JSON text.
func RedactSecrets(v any) any { return redact(v, urlDefault) }

// redact is RedactSecrets; kind is what URLs in v are for.
func redact(v any, kind urlKind) any {
	if arr, ok := ojson.Arr(v); ok {
		return ojson.Map(arr, func(x any) any { return redact(x, kind) })
	}
	if s, ok := v.(string); ok {
		return redactString(s, kind)
	}
	o, ok := ojson.AsObj(v)
	if !ok {
		return v
	}
	out := ojson.New()
	for _, k := range o.Keys() {
		val := o.Get(k)
		if _, list := ojson.Arr(val); list && k == publicKeys {
			out.Set(k, val)
		} else if s, ok := val.(string); isSecretField(k) || (ok && strings.EqualFold(k, "key") && keyMaterial.MatchString(s)) {
			out.Set(k, hide(val))
		} else {
			out.Set(k, redact(val, kindOf(k, kind)))
		}
	}
	return out
}

// hide replaces the value of a secret field.
func hide(v any) any {
	if arr, ok := ojson.Arr(v); ok {
		return ojson.Map(arr, hide)
	}
	if o, ok := ojson.AsObj(v); ok && o.Len() == 0 {
		return v
	}
	if _, ok := v.(bool); ok || ojson.IsNullish(v) || v == "" {
		return v
	}
	return hidden
}

// jsonField is a field with a text or number value in JSON, which may be part of other text.
var jsonField = regexp.MustCompile(`("(?:[^"\\]|\\.)*")(\s*:\s*)("(?:[^"\\]|\\.)+"|-?\d[\d.eE+-]*)`)

// userInfo is the user name and password in a URL of any scheme.
var userInfo = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/?#"'<>]*@`)

// urlParam is a parameter in a query or fragment.
var urlParam = regexp.MustCompile(`([?&#])([\w.-]+)=([^&#\s"'<>]+)`)

func redactString(s string, kind urlKind) string {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if parsed, err := ojson.Parse([]byte(t)); err == nil {
			before, _ := ojson.Stringify(parsed)
			if after, ok := ojson.Stringify(redact(parsed, kind)); ok && after != before {
				return after
			}
			return redactFields(s) // sees repeated fields, of which Parse keeps the last
		}
	}
	s = userInfo.ReplaceAllString(redactFields(s), "${1}"+hidden+"@")
	s = urlPattern.ReplaceAllStringFunc(s, func(u string) string { return redactURL(u, kind) })
	// Also addresses that urlPattern doesn't know, such as host?token=...
	return urlParam.ReplaceAllStringFunc(s, func(p string) string {
		m := urlParam.FindStringSubmatch(p)
		if !isSecretField(m[2]) || placeholder.MatchString(m[3]) {
			return p
		}
		return m[1] + m[2] + "=" + hidden
	})
}

// redactFields hides the values of secret fields of JSON within s.
func redactFields(s string) string {
	return jsonField.ReplaceAllStringFunc(s, func(f string) string {
		m := jsonField.FindStringSubmatch(f)
		name, err := ojson.Parse([]byte(m[1]))
		if n, ok := name.(string); err != nil || !ok || !isSecretField(n) {
			return f
		}
		return m[1] + m[2] + `"` + hidden + `"`
	})
}

// urlPattern matches http(s) URLs, and addresses without a scheme as dynamic DNS servers are
// written: ddns.example/update?token=...
var urlPattern = regexp.MustCompile(`(?i)(https?://|\b([^\s/@"'<>]+:[^\s/@"'<>]*@)?([a-z0-9-]+\.)+[a-z0-9-]+(:\d+)?/)[^\s"'<>]*`)

// urlParts splits what urlPattern matches: scheme, userinfo, host, path, query and fragment.
var urlParts = regexp.MustCompile(`(?i)^(https?://)?(?:([^/?#]*)@)?([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$`)

// placeholder is a value the gateway fills in, such as %h for the host name.
var placeholder = regexp.MustCompile(`^%[a-zA-Z]$`)

// macAddress looks like user info when a sentence has one before an @.
var macAddress = regexp.MustCompile(`(?i)^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

func redactURL(u string, kind urlKind) string {
	end := strings.TrimRight(u, ".,;:!)]}")
	tail := u[len(end):]
	m := urlParts.FindStringSubmatch(end)
	if m == nil {
		return u
	}
	scheme, user, host, path, query, fragment := m[1], m[2], m[3], m[4], m[5], m[6]
	if user != "" && (scheme != "" || !macAddress.MatchString(user)) {
		user = hidden
	}
	if user != "" {
		user += "@"
	}
	if (kind == urlWebhook || isWebhookField(path)) && len(path) > 1 {
		return scheme + user + host + "/" + hidden + tail
	}
	if len(query) > 1 && kind != urlRedirect {
		params := strings.Split(query[1:], "&")
		for i, p := range params {
			name, value, assigned := strings.Cut(p, "=")
			switch {
			case !assigned && p != "":
				params[i] = hidden
			case value != "" && !placeholder.MatchString(value):
				params[i] = name + "=" + hidden
			}
		}
		query = "?" + strings.Join(params, "&")
	}
	return scheme + user + host + path + query + fragment + tail
}
