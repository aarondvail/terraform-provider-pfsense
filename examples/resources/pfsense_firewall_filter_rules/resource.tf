# LAN rules, top to bottom
resource "pfsense_firewall_filter_rules" "lan" {
  interface = "lan"
  rules = [
    {
      type        = "block"
      ip_protocol = "inet6"
      source      = "The_Ugly"
      description = "No IPv6 for the VPN-only hosts"
    },
    {
      source      = "The_Bad"
      gateway     = "PIASWEDEN_VPNV4"
      tag         = "NO_WAN_EGRESS_FROM_THE_BAD"
      description = "VPN-only hosts out through Sweden"
    },
    {
      source      = "lan"
      gateway     = "WAN_DHCP"
      description = "Default allow LAN to any rule"
    },
  ]
}

# floating rules
resource "pfsense_firewall_filter_rules" "floating" {
  interface = "floating"
  rules = [
    {
      type        = "reject"
      interfaces  = "wan"
      direction   = "out"
      quick       = true
      tagged      = "NO_WAN_EGRESS_FROM_THE_BAD"
      gateway     = "WAN_DHCP"
      description = "Kill switch: never let VPN-only traffic out the WAN"
    },
  ]
}
