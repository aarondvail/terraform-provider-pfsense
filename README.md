# Terraform Provider for pfSense

> [!NOTE]
> **aarondvail fork.** The `vail` branch is upstream `main` plus the `feature/*` and `fix/*` branches merged in,
> released to the Terraform Registry as [`aarondvail/pfsense`](https://registry.terraform.io/providers/aarondvail/pfsense/latest/docs)
> with versions `<upstream>-vail.N` (e.g. `0.22.0-vail.12`). Features are offered back upstream from their own branches;
> once one is merged there, it drops out of this branch. See [What this fork adds](#what-this-fork-adds).

[![Registry](https://img.shields.io/badge/aarondvail%2Fpfsense-Terraform%20Registry-blue)](https://registry.terraform.io/providers/aarondvail/pfsense/latest/docs)
[![Upstream](https://img.shields.io/badge/upstream-marshallford%2Fpfsense-lightgrey)](https://registry.terraform.io/providers/marshallford/pfsense/latest/docs)
[![Go Report Card](https://goreportcard.com/badge/github.com/marshallford/terraform-provider-pfsense)](https://goreportcard.com/report/github.com/marshallford/terraform-provider-pfsense)

Configure [pfSense](https://www.pfsense.org/) firewall/router with Terraform. Validated with pfSense CE, compatibility with pfSense Plus is not guaranteed.

## Support Matrix

> [!WARNING]
> All versions released prior to `v1.0.0` are to be considered [breaking changes](https://semver.org/#how-do-i-know-when-to-release-100).

| Release  | pfSense            | Terraform |
| :------: | :----------------: | :-------: |
| < v1.0.0 | >= 2.6.0, <= 2.8.1 | >= 1.12.0 |
| `-vail.N` | 2.9.2 (CE) | >= 1.14.0 (uses actions) |

## Using this fork

```terraform
terraform {
  required_providers {
    pfsense = {
      source  = "aarondvail/pfsense"
      version = "0.22.0-vail.12"
    }
  }
}
```

Switching an existing configuration from `marshallford/pfsense` keeps its state:

```shell
terraform state replace-provider registry.terraform.io/marshallford/pfsense registry.terraform.io/aarondvail/pfsense
terraform init -upgrade
```

## What this fork adds

Every resource below reads and writes pfSense through the same PHP path as upstream (Diagnostics > Command
Prompt), with values sent base64-encoded and each command run in its own scope.

| Area | Resources / data sources | Notes |
| :--- | :--- | :--- |
| DNS Forwarder (dnsmasq) | `pfsense_dnsforwarder_hostoverride`, data source `pfsense_dnsforwarder_hostoverrides`, action `pfsense_dnsforwarder_apply` | Host overrides with aliases. |
| NAT | `pfsense_firewall_nat_port_forward`, data source `pfsense_firewall_nat_port_forwards`, `pfsense_firewall_nat_outbound` | Port forwards keep their associated filter rule. Outbound NAT is one resource for the mode plus the ordered rule list. |
| Firewall rules | `pfsense_firewall_filter_rules` | One resource per interface, interface group or `floating`, holding the ordered rule list. Separators and associated NAT rules are left where they are; rule trackers are kept. |
| Firewall schedules | `pfsense_firewall_schedule` | Weekly or date ranges. |
| Interfaces | `pfsense_interface`, `pfsense_interface_vlan`, `pfsense_interface_bridge`, `pfsense_interface_lagg` | Assignment and addressing (IPv4 and IPv6, including DHCPv6 prefix delegation and track6). Applied like the GUI's Apply button. |
| Interface status | data source `pfsense_interface_status` | Live addresses, gateways and link status (what Status > Interfaces shows), e.g. for the WAN address as an output. |
| Gateways | `pfsense_gateway`, `pfsense_gateway_group` | Changing a gateway's `name` renames it in place and moves every rule, route, group member, default gateway and interface that uses it. Groups give tiered failover / load balancing. |
| DHCP | `pfsense_dhcpv4_server`, `pfsense_dhcpv6_server` (with Router Advertisements), `pfsense_dhcpv6_staticmapping` | Server settings per interface. Static mappings and unmodeled options are never touched. |
| System | `pfsense_system_ipv6` | Allow IPv6, prefer IPv4, local IPv6 DNS record. |

Behaviour shared by these resources:

- **Only modeled fields change.** Anything pfSense stores that the resource doesn't model is kept as it is, and a save
  that changes nothing writes nothing.
- **Deletes check first.** Removing something that is still in use (an interface with rules or DHCP, a gateway in a
  rule or group, a VLAN under an interface, a schedule in a rule) is refused with the list of what uses it.
- **Apply is optional per resource** (`apply`, default `true`), so several changes can be applied once.
- **Addresses must be written canonically** (`2001:db8::1`, not `2001:DB8:0::1`): pfSense reads them back canonical.
- Settings and server-level resources (`pfsense_dhcpv4_server`, `pfsense_dhcpv6_server`, `pfsense_system_ipv6`,
  `pfsense_firewall_nat_outbound`, `pfsense_firewall_filter_rules`) only leave Terraform state on destroy.

### Fork releases

| Version | Adds |
| :--- | :--- |
| `0.22.0-vail.2` | DNS Forwarder host overrides (resource, data source, apply action). |
| `0.22.0-vail.3` | NAT port forwards. |
| `0.22.0-vail.4` | Fix: form fields sent in numeric order (`aliashost2` before `aliashost10`), so long alias lists keep their order. |
| `0.22.0-vail.5` | Outbound NAT (mode and ordered rules). |
| `0.22.0-vail.6` | Firewall rules; fix: every PHP command runs in its own scope. |
| `0.22.0-vail.7` | Interfaces, VLANs, bridges, LAGGs, gateways, schedules, DHCPv4 server settings. |
| `0.22.0-vail.8` | IPv6: DHCPv6 server + RA, DHCPv6 static mappings, Allow IPv6, WAN prefix delegation, track6; canonical address check. |
| `0.22.0-vail.9` | `pfsense_interface_status` data source. |
| `0.22.0-vail.10` | Fix: interface status reports the IPv4 prefix as a length (`24`), not a mask. |
| `0.22.0-vail.11` | Gateway groups. |
| `0.22.0-vail.12` | Gateway rename in place, moving every reference. |

Planned: OpenVPN, IPsec and WireGuard; a DNS override delete that checks pfSense's reply during busy applies.

## Development Requirements

- [Terraform](https://developer.hashicorp.com/terraform/downloads)
- [Go](https://golang.org/doc/install)

## Building The Provider

1. Clone the repository
2. Enter the repository directory
3. Build the provider using the Go `install` command:

```shell
go install
```

## Adding Dependencies

This provider uses [Go modules](https://github.com/golang/go/wiki/Modules).
Please see the Go documentation for the most up to date information about using Go modules.

To add a new dependency `github.com/author/dependency` to your Terraform provider:

```shell
go get github.com/author/dependency
go mod tidy
```

Then commit the changes to `go.mod` and `go.sum`.

## Developing the Provider

If you wish to work on the provider, you'll first need [Go](http://www.golang.org) installed on your machine (see [Requirements](#development-requirements) above).

To compile the provider, run `go install`. This will build the provider and put the provider binary in the `$GOPATH/bin` directory.

To generate or update documentation, run `make docs`.

In order to run the full suite of Acceptance tests, run `make test/acc`.

*Note:* Acceptance tests create real resources, and often cost money to run.

```shell
make test/acc
```
