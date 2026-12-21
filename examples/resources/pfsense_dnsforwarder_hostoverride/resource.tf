# simple
resource "pfsense_dnsforwarder_hostoverride" "example" {
  host        = "foobar"
  domain      = "example.com"
  ip_address  = "1.1.1.1"
  description = "an example"
}

# additional aliases example
resource "pfsense_dnsforwarder_hostoverride" "aliases_example" {
  host       = "multi"
  domain     = "example.com"
  ip_address = "2.2.2.2"
  aliases = [
    {
      host   = "second"
      domain = "example.com"
    },
    {
      host   = "third"
      domain = "example.com"
    },
  ]
}
