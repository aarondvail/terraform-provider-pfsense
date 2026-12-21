# forward HTTPS on the WAN address to an internal host, with an associated filter rule
resource "pfsense_firewall_nat_port_forward" "https" {
  interface           = "wan"
  protocol            = "tcp"
  destination_address = "wanip"
  destination_port    = "443"
  target              = "172.16.240.3"
  target_port         = "443"
  description         = "Web server"
}

# port range and aliases, pure NAT reflection
resource "pfsense_firewall_nat_port_forward" "rtp" {
  interface           = "wan"
  protocol            = "udp"
  destination_address = "wanip"
  destination_port    = "PBX_RTP"
  target              = "PBX_HOST"
  target_port         = "PBX_RTP"
  nat_reflection      = "purenat"
  description         = "PBX RTP"
}

# IPv6
resource "pfsense_firewall_nat_port_forward" "ssh_v6" {
  interface           = "wan"
  ip_protocol         = "inet6"
  protocol            = "tcp"
  source_address      = "2001:db8:100::/48"
  destination_address = "wanip"
  destination_port    = "2222"
  target              = "fd00::22"
  target_port         = "22"
  nat_reflection      = "disable"
  description         = "SSH over IPv6"
}
