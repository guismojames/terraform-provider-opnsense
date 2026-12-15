# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Sections used: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
Prefix entries with the resource or data source name when relevant, for example
`resource/opnsense_xxx: ...`.

## [Unreleased]

### Added

- **New resources:** `opnsense_ipsec_connection`, `opnsense_ipsec_connection_local`,
  `opnsense_ipsec_connection_remote`, `opnsense_ipsec_connection_child` and
  `opnsense_ipsec_pre_shared_key` (IPsec connections, import by UUID).
- **New resource:** `opnsense_routes_static_route` (static routes, import by UUID).
- **New resource:** `opnsense_routing_gateway` (gateways, import by UUID or name).
- **New resources:** `opnsense_netsnmp_general` and `opnsense_netsnmp_user` (Net-SNMP plugin settings
  and SNMPv3 users).
- **New resource:** `opnsense_firewall_category` (import by UUID or by name).
- **New data source:** `opnsense_firewall_category` (look up a category by name).
- **New resource:** `opnsense_firewall_destination_nat_rule` (port forward, import by UUID).
- **New resource:** `opnsense_firewall_one_to_one_nat_rule` (one-to-one NAT, import by UUID).
- **New resource:** `opnsense_firewall_source_nat_rule` (outbound NAT, import by UUID).
- **New resource:** `opnsense_firewall_filter_rule` (import by UUID).
- **New resource:** `opnsense_firewall_alias` (import by UUID or by name).
- Initial provider skeleton (Terraform Plugin Framework, protocol 6).
- Provider configuration: `uri`, `api_key`, `api_secret`, `insecure`, with
  `OPNSENSE_*` environment variable fallbacks.
- OPNsense REST API client (`internal/client`): HTTP Basic authentication,
  TLS verification switch, helpers for the `searchItem`, `getItem`,
  `addItem`, `setItem`, `delItem` and `reconfigure` endpoints, and errors
  that report OPNsense validation messages.
- The provider now checks the `uri` format during configuration.
- The API client decodes the HTML entities OPNsense puts in its JSON output
  (`&amp;`, `&lt;`, `&gt;`), so values such as descriptions read back unchanged.

### Fixed

- The changes of resources applied in parallel no longer restart a service twice at once: the apply
  calls of each service are serialized (a concurrent restart could fail to start snmpd).

[Unreleased]: https://bitbucket.org/open/terraform-provider-opnsense/commits/
