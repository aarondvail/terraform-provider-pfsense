# hybrid mode: these rules first, then pfSense's automatic ones
resource "pfsense_firewall_nat_outbound" "this" {
  mode = "hybrid"
  rules = [
    {
      interface   = "opt4"
      source      = "The_Bad"
      target      = "opt4ip"
      ip_protocol = "inet"
      description = "LAN hosts out through the VPN"
    },
    {
      interface   = "wan"
      source      = "172.16.0.0/16"
      protocol    = "udp"
      no_nat      = true
      destination = "10.0.0.0/8"
      description = "No NAT to the site-to-site network"
    },
  ]
}
