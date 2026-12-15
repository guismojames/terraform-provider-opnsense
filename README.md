# Terraform / OpenTofu Provider for OPNsense

[![License: MPL-2.0](https://img.shields.io/badge/License-MPL_2.0-brightgreen.svg)](LICENSE)

Manage [OPNsense](https://opnsense.org/) firewalls as code with
[Terraform](https://www.terraform.io/) or [OpenTofu](https://opentofu.org/),
through the OPNsense REST API.

> **Status: early development.** The configuration interface may change before
> `v1.0.0`.

## Resources

| Resource | Description |
|---|---|
| [`opnsense_firewall_alias`](docs/resources/firewall_alias.md) | Firewall aliases (import by UUID or name) |
| [`opnsense_firewall_category`](docs/resources/firewall_category.md) | Firewall categories (import by UUID or name) |
| [`opnsense_firewall_filter_rule`](docs/resources/firewall_filter_rule.md) | Firewall filter rules (import by UUID) |
| [`opnsense_firewall_source_nat_rule`](docs/resources/firewall_source_nat_rule.md) | Outbound (source) NAT rules (import by UUID) |
| [`opnsense_firewall_destination_nat_rule`](docs/resources/firewall_destination_nat_rule.md) | Destination NAT rules, port forwards (import by UUID) |
| [`opnsense_firewall_one_to_one_nat_rule`](docs/resources/firewall_one_to_one_nat_rule.md) | One-to-one NAT rules (import by UUID) |
| [`opnsense_ipsec_connection`](docs/resources/ipsec_connection.md) | IPsec connections, IKE phase 1 (import by UUID) |
| [`opnsense_ipsec_connection_local`](docs/resources/ipsec_connection_local.md) | Local authentication of an IPsec connection (import by UUID) |
| [`opnsense_ipsec_connection_remote`](docs/resources/ipsec_connection_remote.md) | Remote authentication of an IPsec connection (import by UUID) |
| [`opnsense_ipsec_connection_child`](docs/resources/ipsec_connection_child.md) | Children of an IPsec connection, ESP phase 2 (import by UUID) |
| [`opnsense_ipsec_pre_shared_key`](docs/resources/ipsec_pre_shared_key.md) | IPsec pre-shared keys (import by UUID) |
| [`opnsense_routes_static_route`](docs/resources/routes_static_route.md) | Static routes (import by UUID) |
| [`opnsense_routing_gateway`](docs/resources/routing_gateway.md) | Gateways (import by UUID or name) |
| [`opnsense_netsnmp_general`](docs/resources/netsnmp_general.md) | Net-SNMP settings, plugin `os-net-snmp` |
| [`opnsense_netsnmp_user`](docs/resources/netsnmp_user.md) | Net-SNMP SNMPv3 users, plugin `os-net-snmp` (import by UUID) |

## Data sources

| Data source | Description |
|---|---|
| [`opnsense_firewall_category`](docs/data-sources/firewall_category.md) | Look up a firewall category by name |

## Requirements

| Tool | Version |
|------|---------|
| [Terraform](https://developer.hashicorp.com/terraform/install) or [OpenTofu](https://opentofu.org/docs/intro/install/) | Terraform >= 1.0 / OpenTofu >= 1.6 (plugin protocol 6) |
| [Go](https://go.dev/doc/install) (development only) | see the `go` directive in [go.mod](go.mod) |
| OPNsense | a release with the REST API enabled |

## Usage

```hcl
terraform {
  required_providers {
    opnsense = {
      source = "guismojames/opnsense"
    }
  }
}

provider "opnsense" {
  uri = "https://opnsense.example.com"
}
```

### Authentication

Create an API key in OPNsense (**System > Access > Users > API keys**) for a
dedicated user that only has the privileges the managed resources need.

| Attribute | Environment variable | Description |
|-----------|----------------------|-------------|
| `uri` | `OPNSENSE_URI` | Base URL of the firewall |
| `api_key` | `OPNSENSE_API_KEY` | API key (sensitive) |
| `api_secret` | `OPNSENSE_API_SECRET` | API secret (sensitive) |
| `insecure` | `OPNSENSE_INSECURE` | Skip TLS verification (default `false`) |

Prefer environment variables (or a secrets manager) to hard-coded credentials.
The same variables are used by the companion
[Ansible collection](https://bitbucket.org/open/ansible-collection-opnsense).

## Documentation

Provider documentation is generated into [docs/](docs/) by
[tfplugindocs](https://github.com/hashicorp/terraform-plugin-docs) and
published on the Terraform and OpenTofu registries.

## Development

```shell
make build      # compile
make test       # unit tests (no firewall needed)
make lint       # golangci-lint
make generate   # format examples and regenerate docs/
make testacc    # acceptance tests against a REAL lab firewall
```

To use a locally built provider, add a `dev_overrides` block to your CLI
configuration (`~/.terraformrc` or `~/.tofurc`):

```hcl
provider_installation {
  dev_overrides {
    "guismojames/opnsense" = "/home/<you>/go/bin"
  }
  direct {}
}
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full workflow.

## Repositories

- Source of truth and contributions: <https://bitbucket.org/open/terraform-provider-opnsense>
- Read-only mirror used for registry releases: `github.com/guismojames/terraform-provider-opnsense`

## License

[Mozilla Public License 2.0](LICENSE).

OPNsense is a registered trademark of Deciso B.V. This project is not
affiliated with or endorsed by Deciso B.V.
