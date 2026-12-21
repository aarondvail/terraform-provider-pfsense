resource "pfsense_gateway" "lab" {
  name            = "LAB_GW"
  interface       = "opt5"
  gateway         = "10.10.10.254"
  monitor_disable = true
  description     = "Lab router"
}
