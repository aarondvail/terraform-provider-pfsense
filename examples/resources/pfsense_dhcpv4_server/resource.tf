resource "pfsense_dhcpv4_server" "lan" {
  interface          = "lan"
  range_from         = "172.16.100.1"
  range_to           = "172.16.199.254"
  dns_servers        = ["172.16.240.3"]
  domain_search_list = "vail-industries.internal"
  default_lease_time = "86400"
}
