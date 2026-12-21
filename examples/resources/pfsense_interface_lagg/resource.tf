resource "pfsense_interface_lagg" "uplink" {
  device   = "lagg0"
  members  = ["igb2", "igb3"]
  protocol = "lacp"
}
