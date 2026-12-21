# specify in format 'interface,ip_protocol,protocol,destination_address,destination_port'
terraform import pfsense_firewall_nat_port_forward.example wan,inet,tcp,wanip,443
