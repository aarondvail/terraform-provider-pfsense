# LAN tracks the prefix WAN gets from the ISP; DHCPv6 hands out addresses, RA tells clients to use it (no SLAAC).
resource "pfsense_dhcpv6_server" "lan" {
  interface             = "lan"
  enabled               = true
  range_from            = "::1000"
  range_to              = "::2000"
  ra_mode               = "managed"
  ra_domain_search_list = "vail-industries.internal"
}
