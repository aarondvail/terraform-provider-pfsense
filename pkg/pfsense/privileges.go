package pfsense

const (
	PrivDiagnosticsCommand            = "WebCfg - Diagnostics: Command"
	PrivDiagnosticsEditFile           = "WebCfg - Diagnostics: Edit File"
	PrivDNSForwarder                  = "WebCfg - Services: DNS Forwarder"
	PrivDNSForwarderEditHost          = "WebCfg - Services: DNS Forwarder: Edit host"
	PrivDNSResolver                   = "WebCfg - Services: DNS Resolver"
	PrivDNSResolverEditHost           = "WebCfg - Services: DNS Resolver: Edit host"
	PrivDNSResolverEditDomainOverride = "WebCfg - Services: DNS Resolver: Edit Domain Override"
	PrivDHCPServer                    = "WebCfg - Services: DHCP Server"
	PrivDHCPServerEditStaticMapping   = "WebCfg - Services: DHCP Server: Edit static mapping"
	PrivFirewallAliases               = "WebCfg - Firewall: Aliases"
	PrivFirewallAliasEdit             = "WebCfg - Firewall: Alias: Edit"
	PrivFirewallSchedules             = "WebCfg - Firewall: Schedules"
	PrivSystemGateways                = "WebCfg - System: Gateways"
	PrivInterfaces                    = "WebCfg - Interfaces: Interface Assignments"
	PrivInterfacesVLAN                = "WebCfg - Interfaces: VLAN"
	PrivInterfacesBridge              = "WebCfg - Interfaces: Bridge"
	PrivInterfacesLAGG                = "WebCfg - Interfaces: LAGG:"
	PrivFirewallRules                 = "WebCfg - Firewall: Rules"
	PrivDHCPv6Server                  = "WebCfg - Services: DHCPv6 Server"
	PrivSystemGatewayGroups           = "WebCfg - System: Gateways: Edit Gateway Groups"
	PrivDHCPv6StaticMapping           = "WebCfg - Services: DHCPv6 Server: Edit static mapping"
	PrivSystemAdvancedNetworking      = "WebCfg - System: Advanced: Networking"
	PrivFirewallNATOutbound           = "WebCfg - Firewall: NAT: Outbound"
	PrivFirewallNATPortForward        = "WebCfg - Firewall: NAT: Port Forward"
	PrivFirewallNATPortForwardEdit    = "WebCfg - Firewall: NAT: Port Forward: Edit"
	PrivFilterReloadStatus            = "WebCfg - Status: Filter Reload Status"
	PrivPackageManagerInstall         = "WebCfg - System: Package Manager: Install Package"
)

type Privileges struct {
	Create []string
	Read   []string
	Update []string
	Delete []string
}
