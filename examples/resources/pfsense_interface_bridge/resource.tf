resource "pfsense_interface_bridge" "tap" {
  device      = "bridge1"
  members     = ["lan", "opt20"]
  description = "LAN + TAP clients"
}
