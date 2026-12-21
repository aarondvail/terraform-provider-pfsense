resource "pfsense_dnsforwarder_hostoverride" "example" {
  for_each   = toset(["a", "b", "c"])
  host       = each.value
  domain     = "example.com"
  ip_address = "10.10.10.10"
  apply      = false
}

resource "terraform_data" "dnsforwarder_apply" {
  triggers_replace = pfsense_dnsforwarder_hostoverride.example

  lifecycle {
    action_trigger {
      events  = [after_create]
      actions = [action.pfsense_dnsforwarder_apply.example]
    }
  }
}

# apply once
action "pfsense_dnsforwarder_apply" "example" {}
