# Changelog

All notable changes to this project are documented here. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

For unifi-mcp, the "public API" is the set of tool names, their arguments and the configuration variables. Renaming or removing any of these is a breaking change.

## [Unreleased]

### Changed

- `unifi_check_updates` returns `unifi_os`, `network_application` and `other_applications` in place of `controller`, each with a `status` of `update_available`, `up_to_date` or `unknown`. To get them it reads two addresses on the UniFi OS console outside the Network application, `/api/info` and `/api/controllers`, and keeps only names, versions and release channels. The raw API tool still can't reach anything outside the Network application.

### Fixed

- `unifi_check_updates` missed UniFi OS and Network application updates ([#123](https://github.com/mattoddie/unifi-mcp/issues/123)). Network 11 removed the endpoint it used, and UniFi OS was never checked. If the console doesn't answer, the status is now `unknown` with the reason, and the console is no longer counted as an up-to-date device.
- `unifi_get_system_info` leaves out `update_available` and `update_downloaded` when they are `false` on a UniFi OS console, where an update can still be waiting.
- `unifi_get_firmware_status` says that the console's own UniFi OS updates aren't in its list.

## [0.11.0] - 2026-12-26

This release hides more secrets, stops traffic rules from reaching everyone by accident, and asks you to confirm deletes that are hard to undo. It has **breaking changes**: see Changed below. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Added

- The audit log records `asked_user` for a call that asked you to confirm and `declined` when you said no, and `confirmed_by` (`user`, or `argument` for `confirm: true`) when a confirmed change went ahead.

### Changed

- **Breaking:** deletes that can't easily be set up again now ask you to confirm through your MCP client (elicitation), saying what will be lost: `unifi_delete_site`, `unifi_forget_device`, `unifi_forget_clients`, `unifi_delete_backup`, `unifi_delete_network`, `unifi_delete_wlan`, `unifi_delete_vpn`, `unifi_delete_radius_profile`, `unifi_delete_radius_account` and `unifi_delete_hotspot_operator`. The answer counts once, only for that exact call, and expires after 10 minutes. It works over stdio, and over HTTP for clients on MCP protocol 2026-07-28 or later. Other clients must pass the new `confirm: true` argument, or the call is refused. Dry runs never ask.
- `unifi_forget_device` and `unifi_delete_backup` check that the device or backup exists first, in dry runs too.
- **Breaking:** on an update, `client_macs` in `unifi_save_traffic_rule` and `unifi_save_traffic_route` replaces only the rule's clients, and `network_ids` only its networks. Each used to replace both, so changing the clients silently dropped the networks. To narrow a rule from a network to one client, pass `network_ids: []` as well.
- **Breaking:** those tools refuse to save a rule without naming who it applies to when given empty lists, `all_clients: false` alone or an empty `target_devices` in `extra`. Pass `all_clients: true` to apply it to everyone.
- **Breaking:** `UNIFI_TIMEOUT_MS` and `MCP_HTTP_PORT` accept only digits, and the server refuses to start otherwise. `30s` was read as 30 milliseconds, and `30,000` as 30.
- **Breaking:** the raw API tool (`unifi_api_request`) refuses a `body` that is text, a number or a boolean, except with `GET`. Pass the object or list itself.
- The website and docs moved to [mcp.mattoddie.dev/unifi](https://mcp.mattoddie.dev/unifi/), next to the other MCP servers. The old address, unifi-mcp.mattoddie.dev, redirects there.

### Fixed

- `unifi_save_traffic_rule` and `unifi_save_traffic_route` applied a rule to every client when given an empty `client_macs` or `network_ids`. `all_clients: false` on a new rule did the same. Both are now refused.
- `unifi_save_traffic_route` could create a route that sends every client's internet traffic elsewhere when `extra` changed the target. The check now covers `extra` too.
- `unifi_archive_alarms` archived every alarm when given an empty `id`. It now refuses.
- A site name that matched one site's short name and another's display name could pick the wrong site in `unifi_move_device` and the zone and policy order tools. The short name or ID now wins, and a display name shared by several sites is refused.
- When a change was sent but no usable answer came back (a timeout, a dropped connection, or a proxy that gave up waiting), the error now says the change may have been made, so it isn't blindly repeated.
- `unifi_create_vouchers` reported a failure when the vouchers were created but their codes couldn't be read back. It now says they were created and where to find the codes.
- `unifi_update_threat_management` says which part was changed when the second of its two changes fails.
- `unifi_list_events` returned an empty list when the logs couldn't be read. It now reports the error, says when one of the two logs is missing, and says when there may be more events than it read.
- `unifi_save_acl_rule` could return an older rule with the same name instead of the one it created.
- A dry run of `unifi_delete_hotspot_operator` for an operator that doesn't exist now says so.
- The tool list sizes in the docs were too low.

### Security

- Some secrets weren't hidden in tool output, dry-run previews and the audit log: OpenVPN client configurations (`openvpn_configuration`), secrets given as numbers or nested in objects, fields such as `pass`, `apiKey` and `preSharedKey`, raw request bodies sent as text, the controller's error messages, and tokens and passwords in web addresses, such as a dynamic DNS server or a webhook. They are now `[redacted]`. **If you use `UNIFI_AUDIT_LOG`, check your existing log files for secrets**, delete or restrict those that have any, and consider changing the secrets.
- Tools that change things refuse arguments that contain `[redacted]`. Saving a value copied from a result used to replace the real password or key.
- With `UNIFI_ALLOW_DELETES` off, the raw API tool could be made to send a delete command by putting `cmd` in a list or sending the body as text. Classic `cmd/` requests are now refused unless the command can be read, and a body sent as text is refused for every request that isn't a `GET`.
- With `UNIFI_ALLOW_DELETES` off, lowering `autobackup_max_files` could still delete old backups. `unifi_update_site_settings` and the raw API tool now refuse that, and refuse to set it when the current value can't be read.

## [0.10.6] - 2026-12-19

A patch release that makes the history tools work on Network 11, which moved history to a new statistics engine. No tool or argument names change. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Added

- On Network 11, `unifi_get_traffic_report` also returns WAN latency and availability (`site`) and gateway temperature (`gw`).

### Fixed

- `unifi_get_traffic_report` returned nothing on Network 11, which moved history to a new statistics engine. It now reads that engine, with the same field names. On Network 11 the result is an object with `source`, `interval`, `from`, `to` and `rows`, at most 720 hours long, and monthly buckets aren't available. The engine keeps hourly points for about a week and 8-hour points beyond, so finer buckets are coarsened, with a `note`.
- `unifi_get_speedtest_results` returned nothing on Network 11. It now reads the v2 speed test history.
- `unifi_list_anomalies` returned an empty list on Network 11, which no longer reports anomalies. It now says so.

## [0.10.5] - 2026-12-18

A patch release that fixes rounding on arm64. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Fixed

- Rounded values, such as client link rates in Mbps, could be off by one in the last digit on arm64 (Apple silicon, Raspberry Pi), where the compiler fused the rounding arithmetic. `tx_rate_mbps` for 866050 kbps showed `866` instead of `866.1` ([#105](https://github.com/mattoddie/unifi-mcp/issues/105)).

## [0.10.4] - 2026-12-12

A patch release with Go 1.27.5's security fixes and an MCP Go SDK fix for integer arguments. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Fixed

- Integer arguments written as `3.0` or `1e2` are accepted again. Updated the official MCP Go SDK to 1.9.1, which fixes this regression from 1.9.0.

### Security

- Built with Go 1.27.5, which fixes five vulnerabilities in the standard library's `net/http`, `encoding/json` and media type parsing (GO-2026-7037, GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052).

## [0.10.3] - 2026-12-10

A fix release from a full review. It closes a gap in the traffic route safety check, checks MAC and IP address arguments strictly, redacts raw system log entries, and makes shutdown and controller detection more robust. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Changed

- `example.env` no longer turns off TLS certificate checking. Set `UNIFI_TLS_FINGERPRINT` (the file has the command to get it), or uncomment one of the alternatives. `.env` files already copied from it are unaffected.
- MAC address arguments are parsed strictly: `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` or `aabbccddeeff`. Values with stray characters or mixed separators, which used to be accepted after dropping the extra characters, are refused.
- IP address arguments are checked before anything is sent: `fixed_ip` on `unifi_update_client` (IPv4), `next_hop` on `unifi_save_route` and `unifi_save_traffic_route`, `forward_ip` on `unifi_save_port_forward`, the static `ip_config` on `unifi_update_device`, and the static IP settings and DNS servers on `unifi_update_wan`.
- `unifi_save_bandwidth_profile` refuses a 0 kbps cap: use -1 for unlimited.
- `unifi_rename_site` and `unifi_archive_alarms` are marked destructive, so MCP clients ask before running them.

### Fixed

- `unifi_save_traffic_route` now refuses an update that would send every client's internet traffic through the route (`matching_target: INTERNET` with all clients), as creating one already did. Routes already set up that way can still be edited.
- `unifi_save_content_filter` checks and normalises `client_macs` like every other tool, instead of storing invalid or dash-separated MAC addresses that never match a client.
- A UniFi OS console that answers with a server error while it is starting is no longer taken for a legacy controller until unifi-mcp restarts. The call fails with a clear message and the next one detects the console type again.
- On shutdown, the HTTP transport now waits (up to 5 seconds) for tool calls in progress to finish, instead of exiting mid-call.
- `UNIFI_URL` without `https://` or `http://` (for example `unifi.local:8443`) is refused at startup, instead of failing on the first request.
- `UNIFI_TIMEOUT_MS` above 24 hours is refused at startup. Very large values used to overflow into a negative timeout that failed every request.
- In read-only mode, the server instructions no longer describe the `unifi_save_*` tools, which only exist with writes enabled.
- A list result too big for the 256 KB output limit now keeps as many whole items as fit, with `returned` updated and a `truncated` note, instead of being cut off mid-item. The output stays valid JSON.
- `unifi_get_system_log` with `raw: true` redacts secret fields, like every other raw output.
- Client lookups (for example in `unifi_update_client`) report a controller error or lost connection as such, instead of saying the client is not known to the controller.
- Clearer argument descriptions for `unifi_update_wan` and the `id` of several `unifi_save_*` tools, and the raw API tool says which reads aren't available in read-only mode.

## [0.10.2] - 2026-12-06

A maintenance release with updated dependencies. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Changed

- Updated the official MCP Go SDK to 1.9.0. It now checks a prompt's required arguments itself, so leaving one out gets the SDK's error message.

## [0.10.1] - 2026-12-03

A maintenance release with an updated Docker base image. unifi-mcp still has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Changed

- The Docker image is built on the latest `gcr.io/distroless/static-debian13` base image.

## [0.10.0] - 2026-11-29

This release makes `unifi_check_firewall_path` evaluate IP and port groups and source ports, and fixes the `triggers` system log class on Network 10.6 and later. It adds one optional argument; no tool or argument names change. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Added

- `unifi_check_firewall_path` evaluates IP groups and port groups ("IP Lists" and "Port Lists" in the UI). A policy that uses one now gives a certain answer instead of being listed under `may_match_first`. A group that can't be found, or has members that can't be parsed, still makes the policy a "maybe" and says why. ([#71](https://github.com/mattoddie/unifi-mcp/issues/71))
- `unifi_check_firewall_path` has an optional `source_port`, for policies that match on the source port (such as replies from UDP 5353 for mDNS or 5540 for Matter). Without it, those policies are still listed under `may_match_first`. ([#71](https://github.com/mattoddie/unifi-mcp/issues/71))

### Fixed

- `unifi_get_system_log` with `class: triggers` failed with HTTP 404 on Network 10.6 and later, where that log class is gone. It now reads the firewall policy and traffic rule hits from the full system log instead: `SECURITY` entries other than IPS threats and honeypot alerts, which are in `threat-alert`. ([#70](https://github.com/mattoddie/unifi-mcp/issues/70))

## [0.9.4] - 2026-11-27

This release fixes setting a fixed IP for a client that connected recently. No tool or argument names change. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Fixed

- `unifi_update_client` with `fixed_ip` no longer fails with "network_id is required" for a client that is online. When the controller's record has no live `network_id`, which happens for clients that connected recently, it now uses the client's last connection network or its entry in the connected-clients list.

## [0.9.3] - 2026-11-26

This release lets `unifi_save_firewall_policy` create allow rules to the Gateway zone, and explains how to order policies. No tool or argument names change. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Fixed

- `unifi_save_firewall_policy` failed with HTTP 400 "Firewall policy create respond traffic not allowed" when creating an `ALLOW` policy to the Gateway zone without `create_allow_respond: false`. It now turns `create_allow_respond` off for policies to the Gateway zone, and refuses `create_allow_respond: true` there with an explanation.
- `unifi_save_firewall_policy`'s description says that a new policy goes after the existing ones between the same zones and that the controller ignores `index`, so policies are moved with `unifi_set_firewall_policy_ordering`.

## [0.9.2] - 2026-11-26

This release fixes `unifi_list_threats` on Network 11 and explains what to do when Network 11 refuses traffic rule changes or the admin list. No tool or argument names change. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Fixed

- `unifi_list_threats` failed with HTTP 404 on Network 11, where the classic `stat/ips/event` endpoint is gone. It now falls back to the v2 system log's `threat-alert` entries and reports the classic error as `legacy_error`. These entries have no IPS signature, so `signature` is the entry's title and the new `message` field describes the detection.
- `unifi_save_traffic_rule` failed with a bare HTTP 501 on Network 11, which no longer creates or changes traffic rules. The error now says to use `unifi_save_firewall_policy` instead.
- `unifi_list_admins` failed with a bare HTTP 400 `api.err.Invalid` on Network 11 on UniFi OS consoles. The error now says that admins are managed in UniFi OS.

## [0.9.1] - 2026-11-17

This release describes what each tool returns and when to use it, gives every argument a description, and stops descriptions from naming tools the current settings turn off. No tool or argument names change. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts.

### Changed

- Tool descriptions say what each tool returns, its defaults and ordering, and which similar tool to use instead, and every argument has a description, including the list arguments `search`, `fields` and `limit`. A description only mentions another tool when that tool is registered, so a read-only server no longer points at write tools such as `unifi_run_rf_scan` and `unifi_refresh_firmware`.

## [0.9.0] - 2026-11-17

This release fixes alarms and DPI statistics on Network 10.6 and later, and renames tools, arguments and output to match the other mattoddie MCP servers ahead of 1.0. unifi-mcp has 148 tools (60 read, 59 write and 29 delete) and 5 prompts. Read the **Breaking** entries before upgrading.

### Added

- `unifi_list_alarms` has `hours` (default 168) and `min_severity` (`low`, `medium`, `high` or `very_high`; default `high`) for the v2 system log fallback below.
- `unifi_get_dpi_stats` has `hours` (default 24) and `limit` (default 25) arguments, sorts biggest first, and names applications and categories from the official API's traffic identification catalogue when `UNIFI_API_KEY` is set. Without a key it returns the numeric IDs and says why.

### Changed

- **Breaking:** `unifi_update_site_setting` is renamed `unifi_update_site_settings`, to match `unifi_get_site_settings`.
- **Breaking:** `unifi_rolling_upgrade` is renamed `unifi_control_rolling_upgrade`: it takes a `start` or `cancel` action, like the family's other `control` tools.
- **Breaking:** `unifi_download_backup`'s `path` argument is renamed `source`, so it isn't mistaken for a destination. It is the backup's path on the controller (`download_path` from `unifi_create_backup`); `filename` still names an automatic backup.
- **Breaking:** `unifi_list_traffic_flows` pages with `page` and `page_size` (default 50) instead of `page` and `limit`, and looks back with `hours` (a number; default 0.25, i.e. 15 minutes) instead of `minutes`. Its output also has `page`.
- **Breaking:** `unifi_get_system_log` returns `{class, page, total, returned, items}`; the entries were under `entries`.
- `hours` on `unifi_list_events` and `unifi_list_rogue_aps` is a number, as on the other tools, so fractions work. The classic event log and rogue AP list round it up to whole hours.
- Tools that set fields to given values (`unifi_set_*`, `unifi_update_*` and `unifi_reset_switch_port`) have the `idempotentHint` annotation.
- **Breaking:** `unifi_get_dpi_stats` returns `{source, by, from, to, total_bytes, count, returned, items}` (or `clients` when `macs` is given) from the v2 traffic endpoint. On controllers without it, the classic response is returned under `data`, with `source` and `v2_error`.
- v2 system log entries in `unifi_list_events`, `unifi_get_system_log` and `unifi_list_alarms` show their message and title with the `{PLACEHOLDER}`s filled in from the entry's parameters, as the UI does.

### Fixed

- `unifi_list_alarms` failed with HTTP 400 `api.err.InvalidObject` on Network 10.6 and later, where the classic `list/alarm` endpoint is gone. It now falls back to the v2 system log (`system-log/all`), filtered by severity, and reports the classic error as `legacy_error` (#63).
- `unifi_get_dpi_stats` returned empty results on Network 10.6 and later, where the classic `stat/sitedpi` and `stat/stadpi` endpoints no longer have data. It now reads the v2 traffic endpoint and falls back to the classic ones (#64).

## [0.8.0] - 2026-11-15

### Added

- `UNIFI_RAW_ALLOWED_PATHS` limits `unifi_api_request` to a comma-separated list of path prefixes, so the `raw` toolset can be enabled narrowly. Prefixes match whole path segments, both as sent and decoded, and the tool's description lists them. The Claude Desktop extension has a **Raw API paths** setting.
- `unifi_download_backup` (write) saves a controller backup, made with `unifi_create_backup` or an automatic one from `unifi_list_backups`, in the directory set by the new `UNIFI_BACKUP_DIR` variable (off by default; the tool exists only when it is set). It writes only inside that directory, through `os.Root`, with mode `0600`, and keeps an existing file unless `overwrite` is true. The Claude Desktop extension has a **Backup folder** setting.
- `unifi_check_firewall_path` (read) answers "what if" questions about the zone-based firewall: for a new connection from a source IP or client MAC to a destination, with protocol and port, it works out both zones from the networks' subnets and reports the first enabled zone policy that matches, with its action. Policies that might match first but depend on things it can't evaluate from addresses (apps, domains, regions, IP and port groups, schedules) are listed with the reason, and matching traffic rules are listed too. It only reads the configuration.
- `unifi_refresh_firmware` (write) asks the controller to re-check Ubiquiti's servers for device firmware. It replaces the `refresh` argument of `unifi_get_firmware_status` and `unifi_check_updates`.

### Changed

- **Breaking:** `UNIFI_TOOLSETS=all`, and the default, no longer include the `raw` toolset (`unifi_api_request`). It reaches every endpoint, including ones the curated tools gate more finely, so it now has to be named, e.g. `UNIFI_TOOLSETS=all,raw`.
- **Breaking:** boolean variables (`UNIFI_ALLOW_WRITES`, `UNIFI_ALLOW_DELETES`, `UNIFI_ALLOW_SECRETS`, `UNIFI_VERIFY_SSL`, `MCP_ALLOW_UNAUTHENTICATED`) accept only `true`/`false`, `1`/`0`, `yes`/`no` and `on`/`off`, and the server refuses to start on anything else. Before, a typo such as `UNIFI_VERIFY_SSL=ture` quietly read as `false`, which turned certificate checks off and counted as an explicit TLS choice.
- **Breaking:** `unifi_get_firmware_status` and `unifi_check_updates` lost their `refresh` argument and only read now. With writes on, it sent a `POST` from a tool marked read-only, without an audit log entry. Use `unifi_refresh_firmware`.
- The minimum Go version for building from source is 1.26.

### Fixed

- `unifi_api_request` refuses paths with empty segments (`//`), `;` or double percent-encoding (`%25`). nginx merges repeated slashes and Tomcat drops `;parameters`, so a path such as `/api/s/default//cmd/devmgr` or `/api/s/default/cmd/devmgr;x` reached `cmd/devmgr` without the check that, with deletes off, only allows commands known not to delete anything. Every API path now refuses a `%` left after decoding.
- `unifi_set_switch_port` with `enabled: true` keeps a port security MAC allow-list. It used to switch port security off, wiping the allow-list.
- `unifi_update_threat_management` with `ips_mode: "disabled"` no longer clears `enabled_categories`; only the fields given are changed.
- The firewall zone and policy order tools page through the integration API's site and zone lists, so a site or zone after the first 200 is found.
- `unifi_set_firewall_policy_ordering` refuses to send a new order when the controller reports no current policy IDs, instead of skipping the check that the new order holds exactly the current IDs.

## [0.7.0] - 2026-11-15

### Added

- `UNIFI_ALLOW_SECRETS` (off by default) gates access to secrets on the server side. When off, no tool offers `include_secrets`, a client that sends it anyway gets redacted output, and `unifi_get_wifi_qr` isn't registered. The startup log line shows `secrets redacted` or `secrets ALLOWED`, and the Claude Desktop extension has an **Allow secrets** setting.

### Changed

- **Breaking:** `include_secrets` and `unifi_get_wifi_qr` now need `UNIFI_ALLOW_SECRETS=true`. Before, any client holding the token could ask for unredacted Wi-Fi passphrases, VPN keys and passwords, even with writes off. Set `UNIFI_ALLOW_SECRETS=true` to keep the old behaviour.

## [0.6.2] - 2026-11-13

### Added

- Each release now has plain binaries for macOS, Linux and Windows on `amd64` and `arm64`, with a `SHA256SUMS` file and build provenance attestations, so you can run unifi-mcp without Docker. See [Running without Docker](docs/deployment.md#running-without-docker).

### Changed

- The docs and the legacy firewall rule tools' descriptions now cover UniFi Network 11. Network 11 moves every site to the zone-based firewall, drops USG gateways and the self-hosted Network application, and needs UniFi OS 6.0. The legacy firewall rule tools don't apply on Network 11, and self-hosted controllers are supported up to Network 10.6. See [Compatibility](docs/compatibility.md#network-11).

### Security

- Built with Go 1.27.4, which fixes an HTTP/1 server crash in the standard library's `net/http` (GO-2026-6859).

## [0.6.1] - 2026-10-22

### Added

- unifi-mcp is published to the [MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.mattoddie/unifi-mcp` with each stable release. The entry lists the container image, run over stdio, and the six Claude Desktop bundles with their SHA-256s. The image carries the `io.modelcontextprotocol.server.name` label the registry checks. See [Releasing](docs/releasing.md#about-the-mcp-registry).

## [0.6.0] - 2026-10-22

### Removed

- **Breaking: lazy tool loading was removed.** Every enabled tool is listed directly again, as in 0.4.0, and the meta-tools `unifi_search_tools`, `unifi_call_tool` and `unifi_call_write_tool` are gone. Clients with their own tool search, such as Claude Code, already defer large tool lists, and lazy mode hid the real tools from them. It also hid each tool's annotations behind two meta-tools, so client confirmations and per-tool permission rules couldn't tell one change from another, and it cost the model extra calls with untyped arguments. `UNIFI_TOOL_MODE` now stops the server if it is set to anything; remove it and use `UNIFI_TOOLSETS` to keep the tool list small. An empty value, or the unfilled `${user_config.tool_mode}` from a 0.5.0 Claude Desktop extension, still counts as unset. See [Keeping the tool list small](docs/configuration.md#keeping-the-tool-list-small) for ready-made toolset combinations and their sizes.
- The Claude Desktop extension no longer has a **Tool mode** setting, and the startup log line no longer shows the tool mode.

## [0.5.0] - 2026-10-22

### Added

- Dry runs: every write and delete tool, and `unifi_api_request` when writes are enabled, takes `dry_run: true`. The tool reads the current state but sends nothing that changes it, and returns the first request it would send with secrets redacted. For updates the preview is a field-level diff (`changed`, `added`, `removed`) against the object the tool read. In a dry run the first state-changing request is stopped before any login, so a preview never changes anything. Controller reads that use `POST` (statistics reports, event, session and log queries) are marked as reads and still run. In lazy mode, pass `dry_run` in the `arguments` of `unifi_call_write_tool`.
- Audit log: `UNIFI_AUDIT_LOG` set to a file path (JSON Lines, created with mode `0600`) or `stderr` records every call of a tool that changes things, including dry runs, failed calls and refused ones: time, tool, arguments with secrets redacted, the state-changing requests sent with their HTTP status, and the outcome. It's off by default. In lazy mode, calls made through `unifi_call_write_tool` are logged under the name of the tool they ran. The server checks the file is writable at startup; a failed write later logs one warning and doesn't affect the tool call.
- The startup log line says whether the audit log is on.
- Every `unifi_list_*` tool, and `unifi_get_speedtest_results`, takes `search` (case-insensitive substring match on names, MACs, IPs and similar) and `fields` (keep only these fields in each item, with dot paths such as `uplink.device_mac`; it also works with `raw: true`). Lists that can grow long also take `limit`. If none of the requested fields exist, the result includes a `hint` listing the available ones. See [Narrowing list results](docs/usage.md#narrowing-list-results).
- New exact-match filters: `state` on `unifi_list_devices`, `network` and `ap_mac` on `unifi_list_clients`, and `up` on `unifi_list_switch_ports`.
- `limit` on `unifi_list_devices` (default 500), `unifi_list_vouchers` (default 200) and `unifi_get_speedtest_results` (default 100).
- The server instructions explain the list arguments once, instead of every tool repeating the descriptions. In full mode `tools/list` grows by about 2.7 KB (6.7%) with the read-only tools and 2% with writes and deletes enabled; in lazy mode it is unchanged and the instructions grow by about 270 bytes.
- QoS rules: `unifi_list_qos_rules`, `unifi_save_qos_rule` and `unifi_delete_qos_rule` limit or prioritise traffic by client, network, app, IP, region or domain.
- NAT rules (DNAT, SNAT and masquerade, separate from port forwards): `unifi_list_nat_rules`, `unifi_save_nat_rule` and `unifi_delete_nat_rule`. Predefined rules can't be changed or deleted.
- Switch ACL rules (MAC ACLs): `unifi_list_acl_rules`, `unifi_save_acl_rule` and `unifi_delete_acl_rule`.
- Object-oriented network policies: `unifi_list_oon_policies`, `unifi_save_oon_policy` and `unifi_delete_oon_policy`.
- `unifi_list_traffic_flows` lists recent flows filtered by client, action, risk, domain or free text. It looks back 15 minutes and returns 50 flows unless asked for more.
- `unifi_list_switch_ports` shows each port's LLDP neighbours and the port that aggregates it.
- `unifi_set_switch_port` configures port mirroring (`mirror_port_idx`) and link aggregation (`aggregate_ports`). Other ports' overrides are kept, except those of the new group's other members, which the controller manages. `op_mode: switch` turns either off and clears their settings.
- `unifi_update_client` locks a wireless client to an access point (`fixed_ap_mac`) or unlocks it (`clear_fixed_ap`). Client summaries show `locked_to_ap`.
- The `security_review` and `troubleshoot_client` prompts look at the new rules and flows.
- **Claude Desktop extension bundles.** Each release now has a one-click `.mcpb` bundle for macOS (Apple silicon and Intel), Windows (x64 and Arm) and Linux (amd64 and arm64). Open it in Claude Desktop and fill in the settings form: no Docker, service or token needed. The form covers the controller, certificate checks, writes and deletes, toolsets, the tool mode (lazy by default) and the audit log. See `docs/clients.md`. `make mcpb` builds them locally.

### Changed

- **Breaking: tools are now loaded lazily by default.** Instead of listing every enabled tool (about 48 KB of definitions read-only, 174 KB with writes and deletes), the server lists three meta-tools, under 3 KB in all: `unifi_search_tools` finds tools by keyword or toolset and returns their full description and input schema, `unifi_call_tool` runs read-only tools, and `unifi_call_write_tool` (only with `UNIFI_ALLOW_WRITES=true`) runs tools that change state. `unifi_call_write_tool` is marked destructive, so clients ask before every change, while reads never prompt. Toolsets, the write and delete switches, argument validation and results are unchanged. To keep the old behaviour, set `UNIFI_TOOL_MODE=full`, which also suits Claude Code (it defers large tool lists itself) and lets you write permission rules for individual tools. See `docs/configuration.md`.
- The startup log line includes the tool mode.
- **Breaking:** every list tool now returns `{total, returned, items}`, as `unifi_list_devices` and `unifi_list_clients` already did. Before, most returned a bare array, so a model couldn't tell when `limit` had cut the list. Tools that returned an object keep their other keys next to the list: `unifi_list_switch_ports` returns `{switch, total, returned, items}` instead of `{switch, ports}`, `unifi_list_wans` `{total, returned, items, health}` instead of `{wans, health}`, and `unifi_list_events` keeps `source` and `legacy_error` when it falls back to the system log, with the events in `items` instead of `events`.
- When `search` is given, `unifi_list_events` and `unifi_list_threats` ask the controller for up to 3000 entries and then apply `limit`, so a search isn't limited to the newest `limit` entries.
- `unifi_get_speedtest_results` lists the newest results first.
- The output-size note now suggests `search` and `fields` too.
- A configuration variable set to exactly `${user_config.<key>}` is treated as unset, like an empty one. Claude Desktop passes an extension setting that was left empty through like that.

### Fixed

- `unifi_update_site_setting` writes `super_*` settings such as `super_mgmt` (auto-backup) through `set/setting/<key>/<id>`, as the UniFi UI does, instead of `rest/setting`.

### Security

- Built with Go 1.27.3, which fixes a `crypto/x509` vulnerability in the standard library (GO-2026-6809).

## [0.4.0] - 2026-10-20

### Security

- **Breaking: the controller's TLS certificate must now be checked, or explicitly not checked.** For an `https` `UNIFI_URL`, the server refuses to start unless `UNIFI_TLS_FINGERPRINT`, `UNIFI_CA_FILE` or `UNIFI_VERIFY_SSL` is set. Before, verification was silently off, so anyone on the network path could impersonate the controller and capture the API key or password. To upgrade, pin the console's certificate with `UNIFI_TLS_FINGERPRINT` (recommended; see `docs/security.md`), or set `UNIFI_VERIFY_SSL=false` to keep the old behaviour. `example.env` already sets `UNIFI_VERIFY_SSL=false`, so a `.env` copied from it keeps working.
- A plain `http://` `UNIFI_URL` now logs a warning that credentials travel unencrypted.
- **Breaking:** `UNIFI_URL` may no longer contain a username or password (`https://user:pass@host`); they ended up in logs and error messages. Use `UNIFI_API_KEY`, or `UNIFI_USERNAME` and `UNIFI_PASSWORD`.
- **Breaking:** `MCP_ALLOW_UNAUTHENTICATED=true` now also requires `MCP_ALLOWED_HOSTS`. Without a token, the Host check is the only protection against a web page reaching the server through DNS rebinding, so the server refuses to start without it.
- **Breaking:** `MCP_AUTH_TOKEN` must be at least 16 characters. Generate one with `openssl rand -hex 32`.
- An `MCP_ALLOWED_HOSTS` entry without a port now only allows an `Origin` on the scheme's default port (80 or 443). List `host:port` to allow a page on another port. Before, `localhost` let a page on any `localhost:<port>` through. Every `Origin` header is checked, and an empty one is rejected.
- The HTTP server now has a 60 second read timeout and a 120 second idle timeout, on top of the header timeout.
- The `healthcheck` command connects to `MCP_HTTP_HOST` when it is a specific address (and to `127.0.0.1` when it is `0.0.0.0` or `::`), and reads `MCP_HTTP_PORT_FILE`.
- With writes on and deletes off, the raw API tool could be made to delete by percent-encoding a letter of the path, e.g. `POST /v2/api/site/default/firewall-policies/batch-d%65lete`, which the delete check didn't recognise but the controller decoded and ran. API paths that percent-encode letters, digits, `-`, `_` or `~` are now refused, and the delete check runs on the decoded path. The check also recognises more verbs (`set-default`, `factory`, `clear`, `purge`, `erase`, `wipe`, `del-`), matches `cmd` keys in any letter case, and, for the classic `cmd/<manager>` endpoints, only sends commands known not to delete anything.
- Controller responses are read up to 64 MiB (a bigger one is an error instead of being read into memory), and JSON nesting is capped at 1000 levels. Tool output returned to the model is capped at 256 KiB, with a note saying it was truncated and how to narrow the request.
- With a username and password, the server logs in again only when the controller answers 401, not 403 (which means the account lacks permission). After a rejected login it waits before trying again (5 seconds, doubling up to 5 minutes) instead of retrying on every tool call, which could lock the account.
- Tools that grant access or can disrupt connectivity are now marked destructive, so MCP clients ask before running them: `unifi_invite_admin`, `unifi_create_site`, `unifi_reconnect_client`, `unifi_unblock_client`, `unifi_update_client` (fixed IPs), `unifi_authorize_guest`, `unifi_unauthorize_guest`, `unifi_create_vouchers`, `unifi_save_hotspot_operator`, `unifi_save_radius_account`, `unifi_save_radius_profile`, `unifi_provision_device`, `unifi_adopt_device`, `unifi_save_ap_group`, `unifi_save_dns_record`, `unifi_save_content_filter`, `unifi_save_bandwidth_profile` and `unifi_save_dynamic_dns`.
- Device and client IDs taken from controller responses are now encoded as path segments.

### Changed

- The Docker base images are pinned by digest (Dependabot keeps them current), the Go toolchain is 1.27.2 in both `go.mod` and the image, and CI runs `govulncheck`.

### Fixed

- The zone-based firewall tools that use the integration API no longer fall back to the only site when the `site` name doesn't match; they report that the site wasn't found.

## [0.3.0] - 2026-10-16

### Changed

- unifi-mcp is rewritten in Go on the official MCP Go SDK, as a drop-in replacement: the tools, their arguments, descriptions and annotations, the prompts, the configuration variables and the output are unchanged (`docs/tools.md` is generated identically, apart from the command named in its header), and every v0.2.0 security fix is kept. The few differences visible from outside:
  - The Docker image is now a single static binary on `gcr.io/distroless/static-debian13` (about 22 MB, with no shell or package manager) and runs as `nonroot` (UID 65532) instead of `node` (UID 1000). Files you mount for `*_FILE` secrets or `UNIFI_CA_FILE` must be readable by that user. The health check is now the binary's own `healthcheck` command.
  - Outside Docker, run the `unifi-mcp` binary (`go install github.com/mattoddie/unifi-mcp/cmd/unifi-mcp@latest` or `make build`) instead of `node dist/index.js`. It also has `version` and `healthcheck` commands, and refuses unknown arguments.
  - At the MCP protocol level, `tools/list` and `prompts/list` return entries in alphabetical order rather than definition order, tool annotations include `idempotentHint: false`, optional prompt arguments omit `required: false`, and calling an unknown tool returns a JSON-RPC error instead of an error result. Clients don't depend on any of these.
  - `UNIFI_CA_FILE` must contain at least one PEM certificate; the server now says so at startup instead of failing on the first request.
  - Connection errors keep the Node-style codes (`ECONNREFUSED`, `ENOTFOUND`, `DEPTH_ZERO_SELF_SIGNED_CERT`, ...) for the common cases; rarer network errors are described in Go's words.

### Fixed

- `unifi_get_dashboard`, and `unifi_get_security_settings` with `include_categories: true`, failed since 0.2.0 because their query string was refused by the new path checks. The query is now sent separately.

## [0.2.0] - 2026-10-15

### Security

- **Breaking:** the HTTP transport now refuses to start without `MCP_AUTH_TOKEN`. Set `MCP_ALLOW_UNAUTHENTICATED=true` only when something in front of the server already authenticates requests.
- **Breaking:** when the server runs with Node directly, `MCP_HTTP_HOST` now defaults to `127.0.0.1` instead of `0.0.0.0`. The Docker image still listens on `0.0.0.0`.
- API paths can no longer escape the Network application. `.` and `..` segments, also percent-encoded (`%2e%2e`), backslashes, control characters, `?` and `#` are refused, and every request is checked to resolve exactly to the intended path. Before, the raw API tool could reach console endpoints outside `/proxy/network` with paths like `/%2e%2e/%2e%2e/api/system`. Site names and object IDs of `.` or `..` are refused too.
- With `UNIFI_ALLOW_DELETES=false`, the raw API tool now also refuses non-`DELETE` requests that delete things, identified by a JSON `cmd` (or path segment) containing delete, forget, revoke, remove, destroy or reset, such as `POST cmd/sitemgr {"cmd": "delete-site"}`.
- New `UNIFI_TLS_FINGERPRINT` pins the controller's certificate by its SHA-256 fingerprint, and new `UNIFI_CA_FILE` trusts a private CA. The server logs a warning at startup when the certificate is neither verified nor pinned, and certificate errors now suggest pinning instead of turning verification off.
- `MCP_ALLOWED_HOSTS` now also rejects requests whose `Origin` header names a host that isn't allowed, and its entries are compared case-insensitively.
- Secret redaction now covers well-known secret fields without the `x_` prefix, such as `password`, `passphrase`, `psk`, `community`, `private_key`, `*_key`, `*secret*`, `*token*`, `configuration_file` and passwords nested in `private_preshared_keys`.

### Changed

- **Breaking:** `unifi_forget_clients` and `unifi_revoke_voucher` are now delete tools, so they need `UNIFI_ALLOW_DELETES=true` as well as `UNIFI_ALLOW_WRITES=true`.
- `unifi_get_firmware_status` with `refresh: true` now needs `UNIFI_ALLOW_WRITES=true`, like `unifi_check_updates`, because it sends a command to the controller.
- The Docker image is based on Node.js 24 LTS again (`node:24-alpine`); Node.js 25 is end of life. Dependabot no longer proposes odd (non-LTS) Node.js majors.

### Fixed

- With username/password auth, concurrent requests that hit an expired session could throw away a session another request had just created and log in again. Re-logins are now tied to the session each request was sent with, and concurrent requests share one login.

## [0.1.0] - 2026-10-11

### Added

- MCP server for UniFi Network with 132 tools in 14 toolsets: overview, devices, clients, switching, wifi, networks, firewall, routing, security, vpn, hotspot, monitoring, admin and raw.
- Five built-in prompts: `network_health_check`, `troubleshoot_client`, `security_review`, `firmware_review` and `wifi_optimization`.
- Support for UniFi OS consoles (API key or local account) and legacy self-hosted controllers (local account), with automatic detection.
- Streamable HTTP (stateless) and stdio transports, with bearer-token auth and a `Host` header allow-list for HTTP.
- Safety switches: read-only by default, `UNIFI_ALLOW_WRITES`, `UNIFI_ALLOW_DELETES` and `UNIFI_TOOLSETS`. Secrets are redacted from output.
- `_FILE` variants of every variable for Docker secrets.
- Multi-arch Docker image (`linux/amd64`, `linux/arm64`) published to GHCR on each release, with SBOM and provenance attestation.
- Documentation, including a tool reference generated from the code.

[Unreleased]: https://github.com/mattoddie/unifi-mcp/compare/v0.11.0...HEAD
[0.11.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.6...v0.11.0
[0.10.6]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.5...v0.10.6
[0.10.5]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.4...v0.10.5
[0.10.4]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.3...v0.10.4
[0.10.3]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.2...v0.10.3
[0.10.2]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/mattoddie/unifi-mcp/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.9.4...v0.10.0
[0.9.4]: https://github.com/mattoddie/unifi-mcp/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/mattoddie/unifi-mcp/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/mattoddie/unifi-mcp/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/mattoddie/unifi-mcp/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.6.2...v0.7.0
[0.6.2]: https://github.com/mattoddie/unifi-mcp/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/mattoddie/unifi-mcp/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mattoddie/unifi-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mattoddie/unifi-mcp/releases/tag/v0.1.0
