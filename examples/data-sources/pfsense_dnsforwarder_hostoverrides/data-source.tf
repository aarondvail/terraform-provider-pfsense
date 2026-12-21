data "pfsense_dnsforwarder_hostoverrides" "this" {}

output "hostoverrides" {
  value = data.pfsense_dnsforwarder_hostoverrides.this.all
}
