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

func isSecretField(name string) bool {
	return secretField.MatchString(name) && !notSecret[name]
}

func isWebhookField(name string) bool { return strings.Contains(strings.ToLower(name), "webhook") }

// keyMaterial matches the values of a field called just "key" that are keys:
// SSH and PEM keys, padded base64 (WireGuard) and long hex. The name is also
// used for site settings (mgmt), events (EVT_AP_Connected) and IDs (24 hex digits), which stay visible.
var keyMaterial = regexp.MustCompile(`^(ssh-|ecdsa-|-----BEGIN )|^[A-Za-z0-9+/_-]{20,}={1,2}$|^[0-9a-fA-F]{32,}$`)

// RedactSecrets strips secret fields (x_passphrase, x_password, community, private_key, ...) from
// arbitrary values, whatever their type; only booleans, null and empty values stay visible. Inside
// other strings it hides credentials in URLs, and secret fields in JSON text.
func RedactSecrets(v any) any { return redact(v, false) }

// redact is RedactSecrets; webhook says v is under a field named like a webhook, whose URLs have
// the secret in their path.
func redact(v any, webhook bool) any {
	if arr, ok := ojson.Arr(v); ok {
		return ojson.Map(arr, func(x any) any { return redact(x, webhook) })
	}
	if s, ok := v.(string); ok {
		return redactString(s, webhook)
	}
	o, ok := ojson.AsObj(v)
	if !ok {
		return v
	}
	out := ojson.New()
	for _, k := range o.Keys() {
		val := o.Get(k)
		if s, ok := val.(string); isSecretField(k) || (ok && strings.EqualFold(k, "key") && keyMaterial.MatchString(s)) {
			out.Set(k, hide(val))
		} else {
			out.Set(k, redact(val, webhook || isWebhookField(k)))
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

func redactString(s string, webhook bool) string {
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[") {
		if parsed, err := ojson.Parse([]byte(t)); err == nil {
			before, _ := ojson.Stringify(parsed)
			if after, ok := ojson.Stringify(redact(parsed, webhook)); ok && after != before {
				return after
			}
			return s
		}
	}
	return urlPattern.ReplaceAllStringFunc(s, func(u string) string { return redactURL(u, webhook) })
}

// urlPattern matches http(s) URLs, and addresses without a scheme as dynamic DNS servers are
// written: ddns.example/update?token=...
var urlPattern = regexp.MustCompile(`(?i)(https?://|\b([^\s/@"'<>]+:[^\s/@"'<>]*@)?([a-z0-9-]+\.)+[a-z0-9-]+(:\d+)?/)[^\s"'<>]*`)

// urlParts splits what urlPattern matches: scheme, userinfo, host, path, query and fragment.
var urlParts = regexp.MustCompile(`(?i)^(https?://)?(?:([^/?#]*)@)?([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$`)

// placeholder is a value the gateway fills in, such as %h for the host name.
var placeholder = regexp.MustCompile(`^%[a-zA-Z]$`)

func redactURL(u string, webhook bool) string {
	end := strings.TrimRight(u, ".,;:!)]}")
	tail := u[len(end):]
	m := urlParts.FindStringSubmatch(end)
	if m == nil {
		return u
	}
	scheme, user, host, path, query, fragment := m[1], m[2], m[3], m[4], m[5], m[6]
	if user != "" {
		user = hidden + "@"
	}
	if (webhook || isWebhookField(path)) && len(path) > 1 {
		return scheme + user + host + "/" + hidden + tail
	}
	if len(query) > 1 {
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
