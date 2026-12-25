package tools

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mattoddie/unifi-mcp/internal/config"
	"github.com/mattoddie/unifi-mcp/internal/unifi"
)

// Name is the MCP server name.
const Name = "unifi-mcp"

// Version is set at build time with -ldflags "-X github.com/mattoddie/unifi-mcp/internal/tools.Version=1.2.3".
var Version = "0.0.0-dev"

func instructions(opts config.Tools) string {
	s := "Tools for monitoring and managing a Ubiquiti UniFi Network controller. " +
		"Start with unifi_get_site_health, unifi_list_devices or unifi_list_clients. " +
		"Most tools take an optional `site`; use unifi_list_sites to find site names. " +
		listHelp
	if opts.AllowWrites {
		s += "unifi_save_* tools create an object when no id is given and update it (changing only the fields passed) when an id is given. " +
			"Write tools are enabled: confirm with the user before restarting devices, blocking clients or changing configuration. " +
			"Every tool that changes something accepts dry_run: true, which reads the current state and returns the request it would send (with a field-level diff for updates) without changing anything. " +
			"Preview big or risky changes with dry_run first and show the user the result before making them."
		if opts.AllowDeletes {
			s += " Tools that delete something that can't easily be set up again (a site, device, network, WiFi network, VPN, backup...) ask the user to confirm through the client; if the client can't ask, they need confirm: true, which you should only pass once the user has agreed to that exact change."
		}
	} else {
		s += "The server is read-only; write tools are disabled (UNIFI_ALLOW_WRITES=false)."
	}
	return s
}

// NewServer creates the MCP server with the tools and prompts allowed by opts.
// registered, when non-nil, receives each registered tool in order.
func NewServer(client *unifi.Client, opts config.Tools, registered *[]Info) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: Name, Version: Version}, &mcp.ServerOptions{Instructions: instructions(opts)})
	c := &Context{Server: s, Client: client, Tools: opts, Registered: registered, audit: newAuditLog(opts.AuditLog), confirm: newConfirmState(), dpi: &dpiCatalog{}, stats: newStatsEngine()}
	c.addAll()
	c.registerAll()
	registerPrompts(s)
	return s
}

// addAll queues every tool of every toolset; registerAll then registers the enabled ones.
func (c *Context) addAll() {
	registerOverview(c)
	registerDevices(c)
	registerClients(c)
	registerSwitching(c)
	registerWifi(c)
	registerNetworks(c)
	registerFirewall(c)
	registerFirewallWhatIf(c)
	registerRouting(c)
	registerSecurity(c)
	registerVPN(c)
	registerHotspot(c)
	registerMonitoring(c)
	registerAdmin(c)
	registerRaw(c)
}
