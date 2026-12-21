resource "pfsense_firewall_nat_port_forward" "example" {
  for_each            = { http = "80", https = "443" }
  interface           = "wan"
  protocol            = "tcp"
  destination_address = "wanip"
  destination_port    = each.value
  target              = "172.16.240.3"
  target_port         = each.value
  apply               = false
}

resource "terraform_data" "firewall_nat_apply" {
  triggers_replace = pfsense_firewall_nat_port_forward.example

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.pfsense_firewall_nat_apply.example]
    }
  }
}

# apply once
action "pfsense_firewall_nat_apply" "example" {}
