# a VLAN interface with a static address
resource "pfsense_interface_vlan" "servers" {
  parent      = "igb1"
  tag         = "10"
  description = "Servers"
}

resource "pfsense_interface" "servers" {
  name         = "opt5"
  device       = pfsense_interface_vlan.servers.device
  description  = "SERVERS"
  ipv4_type    = "static"
  ipv4_address = "10.10.10.1"
  ipv4_prefix  = "24"
}
