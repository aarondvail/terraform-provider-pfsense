# Sweden first; Romania only while Sweden is down. Use the group name as a firewall rule's gateway.
resource "pfsense_gateway_group" "pia_bad" {
  name = "PIA_Bad"
  members = [
    { gateway = "PIASWEDEN_VPNV4", tier = 1 },
    { gateway = "PIAROMANIA_VPNV4", tier = 2 },
  ]
  trigger     = "down"
  description = "Sweden, Romania as backup"
}
