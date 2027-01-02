package tools

import (
	"context"
	"strings"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

// Update statuses. "unknown" is its own answer: a check that failed must never
// read as "no updates".
const (
	updateAvailable = "update_available"
	upToDate        = "up_to_date"
	updateUnknown   = "unknown"
)

const checkInConsole = "Check the console's own settings, under Control Plane > Updates."

// consoleDevice reports whether a stat/device entry is the UniFi OS console
// itself. Its updates are UniFi OS updates, which "upgradable" doesn't cover.
func consoleDevice(client *unifi.Client, device any) bool {
	return client.IsUnifiOS() && ojson.StrictEq(ojson.Get(device, "type"), "udm")
}

func unknownUpdate(reason string) *Obj {
	return ojson.New("status", updateUnknown, "reason", reason+" "+checkInConsole)
}

// versionUpdate compares an installed version with what the console offers:
// a version, or null when nothing is waiting. Anything else is unknown.
func versionUpdate(installed, offered, channel any) *Obj {
	out := unifi.Compact("status", updateUnknown, "installed", versionText(installed), "release_channel", versionText(channel))
	latest, isText := offered.(string)
	switch {
	case ojson.IsUndefined(offered) || (!isText && offered != nil):
		out.Set("reason", "The console didn't say whether an update is waiting. "+checkInConsole)
	case latest == "" || sameVersion(installed, latest):
		out.Set("status", upToDate)
	default:
		out.Set("status", updateAvailable).Set("available", latest)
	}
	return out
}

func versionText(v any) any {
	if s, ok := v.(string); ok && s != "" {
		return s
	}
	return U
}

// sameVersion ignores a leading "v" and a build number on only one side (6.1.14 and v6.1.14.37529).
func sameVersion(a any, b string) bool {
	s, ok := a.(string)
	if !ok || s == "" {
		return false
	}
	s, b = strings.TrimPrefix(s, "v"), strings.TrimPrefix(b, "v")
	return s == b || strings.HasPrefix(s, b+".") || strings.HasPrefix(b, s+".")
}

// consoleUpdates reads the updates waiting for UniFi OS and the applications on the console.
func consoleUpdates(ctx context.Context, client *unifi.Client) (unifiOS, network *Obj, others []any) {
	others = []any{}
	if info, err := client.ConsoleGet(ctx, unifi.ConsoleInfo); err != nil {
		unifiOS = unknownUpdate("Couldn't read UniFi OS updates: " + err.Error() + ".")
	} else {
		offered := ojson.Get(info, "latestUpdate")
		if o, ok := ojson.AsObj(offered); ok {
			offered = ojson.Coalesce(o.Get("version"), o.Get("firmwareVersion"), U)
		}
		unifiOS = versionUpdate(ojson.Get(info, "hardware", "firmwareVersion"), offered, ojson.Get(info, "releaseChannel"))
	}

	apps, err := client.ConsoleGet(ctx, unifi.ConsoleApplications)
	if err != nil {
		return unifiOS, unknownUpdate("Couldn't read application updates: " + err.Error() + "."), others
	}
	for _, app := range arr(apps) {
		name, _ := ojson.Get(app, "name").(string)
		version := versionText(ojson.Get(app, "version"))
		if name == "" || ojson.IsUndefined(version) || ojson.StrictEq(ojson.Get(app, "isInstalled"), false) {
			continue
		}
		update := versionUpdate(version, ojson.Get(app, "updateAvailable"), ojson.Get(app, "releaseChannel"))
		if name == "network" {
			network = update
		} else {
			others = append(others, ojson.New("name", name).Assign(update))
		}
	}
	if network == nil {
		network = unknownUpdate("The console didn't list the Network application.")
	}
	return unifiOS, network, others
}

// networkUpdate reads the Network application's own record of its latest
// version. Network 11 removed it. On UniFi OS a "no update" here isn't
// reliable, because the console manages the updates, so only a positive counts.
func networkUpdate(ctx context.Context, client *unifi.Client, site string) *Obj {
	res, err := client.SiteGet(ctx, site, "stat/fwupdate/latest-version", nil)
	if err != nil {
		return ojson.New("status", updateUnknown, "reason", "Couldn't read the latest Network application version: "+err.Error()+".")
	}
	latest := first(res)
	switch available := ojson.Get(latest, "update_available"); {
	case ojson.StrictEq(available, true):
		return unifi.Compact("status", updateAvailable, "available", versionText(ojson.Get(latest, "version")))
	case ojson.StrictEq(available, false) && !client.IsUnifiOS():
		return unifi.Compact("status", upToDate, "installed", versionText(ojson.Get(latest, "version")))
	}
	return ojson.New("status", updateUnknown, "reason", "The controller didn't say whether an update is waiting.")
}
