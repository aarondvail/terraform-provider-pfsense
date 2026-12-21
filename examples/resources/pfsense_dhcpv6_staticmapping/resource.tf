resource "pfsense_dhcpv6_staticmapping" "docker" {
  interface  = "lan"
  duid       = "00:01:00:01:2a:bc:de:f0:00:11:22:33:44:55"
  ip_address = "::240:3"
  hostname   = "Vail-Docker"
}
