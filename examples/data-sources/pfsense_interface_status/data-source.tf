data "pfsense_interface_status" "wan" {
  name = "wan"
}

output "wan_ipv4" {
  value = data.pfsense_interface_status.wan.ipv4_address
}

output "wan_ipv6" {
  value = data.pfsense_interface_status.wan.ipv6_address
}
