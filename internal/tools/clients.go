package tools

import (
	"context"
	"fmt"

	"github.com/mattoddie/unifi-mcp/internal/ojson"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

func findClientRecord(ctx context.Context, client *unifi.Client, site, m string) (*Obj, error) {
	res, err := client.SiteGet(ctx, site, "stat/user/"+m, nil)
	if err != nil {
		// The controller answers 400 (or 404) for a MAC it doesn't know. Anything
		// else, such as a server error or lost connection, is a real failure.
		if status := httpStatus(err); status != 400 && status != 404 {
			return nil, err
		}
		res = []any{}
	}
	record := first(res)
	if !ojson.Truthy(record) {
		return nil, fmt.Errorf("Client %s is not known to the controller on site %s", m, site)
	}
	return asObj(record), nil
}

// clientNetworkID finds the network a client is on. stat/user only carries the
// live network_id some of the time (it can be missing for an online client,
// e.g. one that connected minutes ago), so it falls back to the stored
// last_connection_network_id and then to the client's entry in stat/sta.
func clientNetworkID(ctx context.Context, client *unifi.Client, site, m string, record *Obj) any {
	for _, key := range []string{"network_id", "last_connection_network_id"} {
		if v := record.Get(key); ojson.Truthy(v) {
			return v
		}
	}
	all, err := client.SiteGet(ctx, site, "stat/sta", nil)
	if err != nil {
		return nil
	}
	active := ojson.Find(arr(all), func(x any) bool { return ojson.StrictEq(ojson.Get(x, "mac"), m) })
	return ojson.Get(active, "network_id")
}

func registerClients(c *Context) {
	client := c.Client
	raw := rawArg()
	clientSearch := []string{"name", "hostname", "mac", "ip", "fixed_ip", "last_ip", "oui", "essid", "network", "note"}
	clientList := listing{
		Search:  clientSearch,
		Filters: map[string]string{"network": "network", "ap_mac": "ap_mac"},
		Limit:   200,
	}

	c.add(Def{
		Toolset: "clients", Name: "unifi_list_clients", Title: "List connected clients",
		Description: "List the clients connected now, with IP, network, AP or switch port, signal, rates, usage and uptime; filter by connection type, guests, network or AP. For offline clients and stored settings (alias, fixed IP, blocked) use unifi_list_known_clients.",
		Hints: []Hint{
			seeTool("unifi_list_client_sessions", "For connection history use unifi_list_client_sessions."),
		},
		Input: props(
			siteArg(),
			P("connection", Enum("all", "wired", "wireless").Opt().D("Filter by connection type (default all)")),
			P("guests_only", Bool().Opt().D("Only guest clients")),
			P("network", Str().Opt().D("Only clients on this network (name)")),
			P("ap_mac", Str().Opt().D("Only clients of this access point")),
			clientList.args(),
			raw,
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			res, err := client.SiteGet(ctx, c.site(a), "stat/sta", nil)
			if err != nil {
				return nil, err
			}
			clients := arr(res)
			switch a.Str("connection") {
			case "wired":
				clients = ojson.Filter(clients, func(x any) bool { return ojson.Truthy(ojson.Get(x, "is_wired")) })
			case "wireless":
				clients = ojson.Filter(clients, func(x any) bool { return !ojson.Truthy(ojson.Get(x, "is_wired")) })
			}
			if a.Truthy("guests_only") {
				clients = ojson.Filter(clients, func(x any) bool { return ojson.Truthy(ojson.Get(x, "is_guest")) })
			}
			return clientList.result(a, clients, func(x *Obj) any { return unifi.SummarizeClient(x) }, asIs), nil
		},
	})

	knownList := listing{Search: clientSearch, Limit: 200}
	c.add(Def{
		Toolset: "clients", Name: "unifi_list_known_clients", Title: "List known clients",
		Description: "List every client the controller has stored, online or offline, most recently seen first, with alias, note, fixed IP and block status. For live connection details use unifi_list_clients or unifi_get_client.",
		Input: props(
			siteArg(),
			P("filter", Enum("all", "blocked", "fixed_ip", "noted", "named").Opt().D("Only blocked clients, clients with a fixed IP, clients with a note, or clients with an alias")),
			knownList.args(),
			raw,
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			res, err := client.SiteGet(ctx, c.site(a), "rest/user", nil)
			if err != nil {
				return nil, err
			}
			users := arr(res)
			truthy := func(k string) func(any) bool {
				return func(u any) bool { return ojson.Truthy(ojson.Get(u, k)) }
			}
			switch a.Str("filter") {
			case "blocked":
				users = ojson.Filter(users, truthy("blocked"))
			case "fixed_ip":
				users = ojson.Filter(users, truthy("use_fixedip"))
			case "noted":
				users = ojson.Filter(users, func(u any) bool { return ojson.Truthy(ojson.Get(u, "noted")) || ojson.Truthy(ojson.Get(u, "note")) })
			case "named":
				users = ojson.Filter(users, truthy("name"))
			}
			ojson.SortStable(users, func(x, y any) float64 {
				return ojson.ToNumber(ojson.Coalesce(ojson.Get(y, "last_seen"), 0.0)) - ojson.ToNumber(ojson.Coalesce(ojson.Get(x, "last_seen"), 0.0))
			})
			return knownList.result(a, users, func(x *Obj) any { return unifi.SummarizeClient(x) }, asIs), nil
		},
	})

	c.add(Def{
		Toolset: "clients", Name: "unifi_get_client", Title: "Get client details",
		Description: "Get one client by MAC: its stored settings (alias, note, fixed IP, blocked) merged with live connection details when it is connected, and an online flag. Errors if the controller has never seen the MAC.",
		Input:       props(siteArg(), macArg(), raw),
		Handler: func(ctx context.Context, a Args) (any, error) {
			m, err := mac(a.Get("mac"))
			if err != nil {
				return nil, err
			}
			s := c.site(a)
			stored, err := client.SiteGet(ctx, s, "stat/user/"+m, nil)
			if err != nil {
				stored = []any{}
			}
			all, err := client.SiteGet(ctx, s, "stat/sta", nil)
			if err != nil {
				return nil, err
			}
			active := ojson.Find(arr(all), func(x any) bool { return ojson.StrictEq(ojson.Get(x, "mac"), m) })
			record := first(stored)
			if !ojson.Truthy(record) && !ojson.Truthy(active) {
				return nil, fmt.Errorf("No client with MAC %s on site %s", m, s)
			}
			if a.Truthy("raw") {
				return ojson.New("stored", ojson.Coalesce(record, nil), "active", ojson.Coalesce(active, nil)), nil
			}
			return ojson.New("online", ojson.Truthy(active)).Assign(unifi.SummarizeClient(ojson.Spread(record, active))), nil
		},
	})

	staCmd := func(name, title, desc string, destructive bool, cmd, key string) {
		d := Def{Toolset: "clients", Name: name, Title: title, Description: desc, Gate: Write, Input: props(siteArg(), macArg())}
		if destructive {
			d.Destructive = boolPtr(true)
		}
		d.Handler = func(ctx context.Context, a Args) (any, error) {
			m, err := mac(a.Get("mac"))
			if err != nil {
				return nil, err
			}
			if _, err := client.Cmd(ctx, c.site(a), "stamgr", cmd, ojson.New("mac", m)); err != nil {
				return nil, err
			}
			return ojson.New(key, m), nil
		}
		c.add(d)
	}
	staCmd("unifi_block_client", "Block client", "Block a client from connecting to the network.", true, "block-sta", "blocked")
	staCmd("unifi_unblock_client", "Unblock client", "Unblock a previously blocked client.", true, "unblock-sta", "unblocked")
	staCmd("unifi_reconnect_client", "Reconnect (kick) client", "Disconnect a wireless client so it reconnects (useful to force a roam or re-authentication).", true, "kick-sta", "reconnected")

	c.add(Def{
		Toolset: "clients", Name: "unifi_forget_clients", Title: "Forget clients",
		Description: "Remove clients and their history (alias, note, fixed IP, statistics) from the controller.",
		Gate:        Delete,
		Input:       props(siteArg(), P("macs", Array(Str()).Min(1).D("MAC addresses to forget"))),
		Confirm: func(ctx context.Context, a Args) (string, error) {
			list, err := macs(a.Arr("macs"))
			if err != nil {
				return "", err
			}
			s := c.site(a)
			known, err := restList(ctx, client, s, "user")
			if err != nil {
				return "", err
			}
			// Every client is named, however many, because all of them are lost; what that
			// means comes first, so a long list can't push it out of sight.
			names := []any{}
			seen := map[any]bool{}
			for _, m := range list {
				if seen[m] {
					continue
				}
				seen[m] = true
				u := ojson.Find(known, func(u any) bool { return ojson.StrictEq(ojson.Get(u, "mac"), m) })
				name := stringOrEmpty(m)
				if !ojson.Truthy(u) {
					name += " (not known to the controller)"
				} else if alias := ojson.Or(ojson.Get(u, "name"), ojson.Get(u, "hostname")); ojson.Truthy(alias) {
					name = quoted(alias) + " (" + name + ")"
				}
				if ojson.Truthy(ojson.Get(u, "use_fixedip")) {
					name += " with fixed IP " + stringOrEmpty(ojson.Get(u, "fixed_ip"))
				}
				names = append(names, name)
			}
			count := "1 client"
			if len(names) != 1 {
				count = fmt.Sprintf("%d clients", len(names))
			}
			return fmt.Sprintf("Forget %s on site %s for good, losing names, notes, fixed IPs, access point locks, blocks and statistics? This can't be undone. To forget: %s.", count, s, joinValues(names, ", ")), nil
		},
		Handler: func(ctx context.Context, a Args) (any, error) {
			list, err := macs(a.Arr("macs"))
			if err != nil {
				return nil, err
			}
			if _, err := client.Cmd(ctx, c.site(a), "stamgr", "forget-sta", ojson.New("macs", list)); err != nil {
				return nil, err
			}
			return ojson.New("forgotten", list), nil
		},
	})

	c.add(Def{
		Toolset: "clients", Name: "unifi_update_client", Title: "Update client settings",
		Destructive: boolPtr(true),
		Description: "Set a known client's alias (name) and note, assign/clear a fixed IP (DHCP reservation), or lock a wireless client to one access point. Only the fields given are changed.",
		Gate:        Write,
		Input: props(
			siteArg(),
			macArg(),
			P("name", Str().Opt().D("Alias to show instead of the hostname (empty string clears it)")),
			P("note", Str().Opt().D("Free-text note (empty string clears it)")),
			P("fixed_ip", Str().Opt().D("IPv4 address to reserve for this client")),
			P("network_id", Str().Opt().D("Network ID the fixed IP belongs to (defaults to the client's current network; see unifi_list_networks)")),
			P("clear_fixed_ip", Bool().Opt().D("Remove the fixed IP reservation")),
			P("fixed_ap_mac", Str().Opt().D("Lock this wireless client to the access point with this MAC address (see unifi_list_devices). It won't roam to other APs.")),
			P("clear_fixed_ap", Bool().Opt().D("Remove the AP lock so the client can roam again")),
		),
		Handler: func(ctx context.Context, a Args) (any, error) {
			if err := checkIPs(true, "fixed_ip", a.Get("fixed_ip")); err != nil {
				return nil, err
			}
			s := c.site(a)
			m, err := mac(a.Get("mac"))
			if err != nil {
				return nil, err
			}
			record, err := findClientRecord(ctx, client, s, m)
			if err != nil {
				return nil, err
			}
			patch := ojson.New()
			if a.Has("name") {
				patch.Set("name", a.Get("name"))
			}
			if a.Has("note") {
				patch.Set("note", a.Get("note")).Set("noted", a.Str("note") != "")
			}
			if a.Truthy("fixed_ip") && a.Truthy("clear_fixed_ip") {
				return nil, errorf("Pass either fixed_ip or clear_fixed_ip, not both")
			}
			if a.Truthy("fixed_ip") {
				networkID := a.Get("network_id")
				if !ojson.Truthy(networkID) {
					networkID = clientNetworkID(ctx, client, s, m, record)
				}
				if !ojson.Truthy(networkID) {
					return nil, errorf("network_id is required because the client's current network is unknown")
				}
				patch.Set("use_fixedip", true).Set("fixed_ip", a.Get("fixed_ip")).Set("network_id", networkID)
			}
			if a.Truthy("clear_fixed_ip") {
				patch.Set("use_fixedip", false)
			}
			if a.Truthy("fixed_ap_mac") && a.Truthy("clear_fixed_ap") {
				return nil, errorf("Pass either fixed_ap_mac or clear_fixed_ap, not both")
			}
			if a.Truthy("fixed_ap_mac") {
				if ojson.Truthy(record.Get("is_wired")) {
					return nil, errorf("Only wireless clients can be locked to an access point")
				}
				apMac, err := mac(a.Get("fixed_ap_mac"))
				if err != nil {
					return nil, err
				}
				patch.Set("fixed_ap_enabled", true).Set("fixed_ap_mac", apMac)
			}
			if a.Truthy("clear_fixed_ap") {
				patch.Set("fixed_ap_enabled", false)
			}
			if patch.Len() == 0 {
				return nil, errorf("Nothing to update: pass name, note, fixed_ip, clear_fixed_ip, fixed_ap_mac or clear_fixed_ap")
			}
			idPath, err := restPath("user", record.Get("_id"))
			if err != nil {
				return nil, err
			}
			res, err := client.SitePut(ctx, s, idPath, patch)
			if err != nil {
				return nil, err
			}
			updated := first(res)
			if ojson.IsNullish(updated) {
				updated = ojson.Spread(record, patch)
			}
			return unifi.SummarizeClient(asObj(updated)), nil
		},
	})
}
