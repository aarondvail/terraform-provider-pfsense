package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

// ================================================================ DHCPv6 server + RA

type DHCPv6ServerModel struct {
	Interface          types.String `tfsdk:"interface"`
	Enabled            types.Bool   `tfsdk:"enabled"`
	RangeFrom          types.String `tfsdk:"range_from"`
	RangeTo            types.String `tfsdk:"range_to"`
	PrefixRangeFrom    types.String `tfsdk:"prefix_range_from"`
	PrefixRangeTo      types.String `tfsdk:"prefix_range_to"`
	PrefixRangeLength  types.String `tfsdk:"prefix_range_length"`
	DNSServers         types.List   `tfsdk:"dns_servers"`
	Domain             types.String `tfsdk:"domain"`
	DomainSearchList   types.String `tfsdk:"domain_search_list"`
	DefaultLeaseTime   types.String `tfsdk:"default_lease_time"`
	MaxLeaseTime       types.String `tfsdk:"max_lease_time"`
	NTPServers         types.List   `tfsdk:"ntp_servers"`
	RAMode             types.String `tfsdk:"ra_mode"`
	RAPriority         types.String `tfsdk:"ra_priority"`
	RAValidLifetime    types.String `tfsdk:"ra_valid_lifetime"`
	RAPreferredLife    types.String `tfsdk:"ra_preferred_lifetime"`
	RAMinInterval      types.String `tfsdk:"ra_min_interval"`
	RAMaxInterval      types.String `tfsdk:"ra_max_interval"`
	RARouterLifetime   types.String `tfsdk:"ra_router_lifetime"`
	RADNSServers       types.List   `tfsdk:"ra_dns_servers"`
	RADomainSearchList types.String `tfsdk:"ra_domain_search_list"`
	RASendDNS          types.Bool   `tfsdk:"ra_send_dns"`
	RAUseDHCPv6DNS     types.Bool   `tfsdk:"ra_use_dhcpv6_dns"`
	Apply              types.Bool   `tfsdk:"apply"`
}

func (m *DHCPv6ServerModel) set(s pfsense.DHCPv6Server) {
	m.Interface, m.Enabled = types.StringValue(s.Interface), types.BoolValue(s.Enabled)
	m.RangeFrom, m.RangeTo = stringOrNull(s.RangeFrom), stringOrNull(s.RangeTo)
	m.PrefixRangeFrom, m.PrefixRangeTo, m.PrefixRangeLength = stringOrNull(s.PrefixRangeFrom), stringOrNull(s.PrefixRangeTo), stringOrNull(s.PrefixRangeLength)
	m.DNSServers, m.NTPServers = listOfStrings(s.DNSServers), listOfStrings(s.NTPServers)
	m.Domain, m.DomainSearchList = stringOrNull(s.Domain), stringOrNull(s.DomainSearchList)
	m.DefaultLeaseTime, m.MaxLeaseTime = stringOrNull(s.DefaultLeaseTime), stringOrNull(s.MaxLeaseTime)

	m.RAMode, m.RAPriority = stringOrNull(s.RAMode), stringOrNull(s.RAPriority)
	m.RAValidLifetime, m.RAPreferredLife = stringOrNull(s.RAValidLifetime), stringOrNull(s.RAPreferredLife)
	m.RAMinInterval, m.RAMaxInterval, m.RARouterLifetime = stringOrNull(s.RAMinInterval), stringOrNull(s.RAMaxInterval), stringOrNull(s.RARouterLifetime)
	m.RADNSServers, m.RADomainSearchList = listOfStrings(s.RADNSServers), stringOrNull(s.RADomainSearchList)
	m.RASendDNS, m.RAUseDHCPv6DNS = types.BoolValue(s.RASendDNS), types.BoolValue(s.RAUseDHCPv6DNS)
}

func (m DHCPv6ServerModel) value(ctx context.Context, d *diag.Diagnostics) pfsense.DHCPv6Server {
	return pfsense.DHCPv6Server{
		Interface: m.Interface.ValueString(), Enabled: m.Enabled.ValueBool(),
		RangeFrom: m.RangeFrom.ValueString(), RangeTo: m.RangeTo.ValueString(),
		PrefixRangeFrom: m.PrefixRangeFrom.ValueString(), PrefixRangeTo: m.PrefixRangeTo.ValueString(),
		PrefixRangeLength: m.PrefixRangeLength.ValueString(), DNSServers: strList(ctx, m.DNSServers, d),
		Domain: m.Domain.ValueString(), DomainSearchList: m.DomainSearchList.ValueString(),
		DefaultLeaseTime: m.DefaultLeaseTime.ValueString(), MaxLeaseTime: m.MaxLeaseTime.ValueString(),
		NTPServers: strList(ctx, m.NTPServers, d), RAMode: m.RAMode.ValueString(), RAPriority: m.RAPriority.ValueString(),
		RAValidLifetime: m.RAValidLifetime.ValueString(), RAPreferredLife: m.RAPreferredLife.ValueString(),
		RAMinInterval: m.RAMinInterval.ValueString(), RAMaxInterval: m.RAMaxInterval.ValueString(),
		RARouterLifetime: m.RARouterLifetime.ValueString(), RADNSServers: strList(ctx, m.RADNSServers, d),
		RADomainSearchList: m.RADomainSearchList.ValueString(), RASendDNS: m.RASendDNS.ValueBool(),
		RAUseDHCPv6DNS: m.RAUseDHCPv6DNS.ValueBool(),
	}
}

type DHCPv6ServerResource struct{ ciCore[DHCPv6ServerModel] }

var _ resource.ResourceWithImportState = (*DHCPv6ServerResource)(nil)

func NewDHCPv6ServerResource() resource.Resource { //nolint:ireturn
	return &DHCPv6ServerResource{ciCore[DHCPv6ServerModel]{
		what: "dhcpv6 server",
		read: func(ctx context.Context, c *pfsense.Client, m *DHCPv6ServerModel, _ *diag.Diagnostics) error {
			s, err := c.GetDHCPv6Server(ctx, m.Interface.ValueString())
			if err == nil {
				m.set(*s)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *DHCPv6ServerModel, d *diag.Diagnostics) error {
			s, err := c.SetDHCPv6Server(ctx, m.value(ctx, d))
			if err == nil {
				m.set(*s)
			}

			return err
		},
		apply: func(ctx context.Context, c *pfsense.Client, m *DHCPv6ServerModel) error {
			return c.ApplyDHCPv6Changes(ctx, m.Interface.ValueString())
		},
		applyOn: func(m *DHCPv6ServerModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *DHCPv6ServerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dhcpv6_server"
}

func (r *DHCPv6ServerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "DHCPv6 server and Router Advertisement settings of one interface (Services > DHCPv6 Server and " +
			"Router Advertisement). On a track6 interface, addresses are suffixes of the delegated prefix ('::1000'). " +
			"Static mappings are pfsense_dhcpv6_staticmapping. Settings not modeled here are kept. Destroying only removes it from Terraform.",
		MarkdownDescription: "DHCPv6 server and Router Advertisement settings of one interface (Services > DHCPv6 Server " +
			"and Router Advertisement). On a `track6` interface, addresses are suffixes of the delegated prefix (`::1000`). " +
			"Static mappings are `pfsense_dhcpv6_staticmapping`. Settings not modeled here are kept. Destroying only " +
			"removes it from Terraform." + privilegesMarkdown(pfsense.DHCPv6Server{}),
		Attributes: map[string]schema.Attribute{
			"interface":           ciKey("Interface: 'lan', 'opt1' ..."),
			"enabled":             ciBool("Enable the DHCPv6 server.", false),
			"range_from":          ciOpt("First address of the pool (a suffix such as '::1000' on a track6 interface)."),
			"range_to":            ciOpt("Last address of the pool."),
			"prefix_range_from":   ciOpt("Prefix delegation range start, for handing prefixes to downstream routers."),
			"prefix_range_to":     ciOpt("Prefix delegation range end."),
			"prefix_range_length": ciOpt("Delegated prefix length, e.g. '64'."),
			"dns_servers":         ciList("DNS servers handed out. Empty for pfSense's default (itself).", false),
			"domain":              ciOpt("Domain name handed out."),
			"domain_search_list":  ciOpt("Domain search list, separated by ';'."),
			"default_lease_time":  ciOpt("Default lease time in seconds."),
			"max_lease_time":      ciOpt("Maximum lease time in seconds."),
			"ntp_servers":         ciList("NTP servers handed out.", false),
			"ra_mode": ciOpt("Router Advertisement mode: 'disabled', 'router', 'unmanaged' (SLAAC only), 'managed' (DHCPv6 only), "+
				"'assist' (DHCPv6 + SLAAC) or 'stateless_dhcp'. Unset leaves radvd on its default.", stringvalidator.OneOf(pfsense.RAModes...)),
			"ra_priority":           ciOpt("Router priority: 'low', 'medium' or 'high'. Unset means medium.", stringvalidator.OneOf(pfsense.RAPriorities...)),
			"ra_valid_lifetime":     ciOpt("Default valid lifetime in seconds."),
			"ra_preferred_lifetime": ciOpt("Default preferred lifetime in seconds."),
			"ra_min_interval":       ciOpt("Minimum RA interval in seconds."),
			"ra_max_interval":       ciOpt("Maximum RA interval in seconds."),
			"ra_router_lifetime":    ciOpt("Router lifetime in seconds."),
			"ra_dns_servers":        ciList("DNS servers advertised in RAs.", false),
			"ra_domain_search_list": ciOpt("Domain search list advertised in RAs, separated by ';'."),
			"ra_send_dns":           ciBool("Advertise DNS servers in RAs (RDNSS).", true),
			"ra_use_dhcpv6_dns":     ciBool("Use the DHCPv6 server's DNS settings in RAs.", false),
			"apply":                 ciApply(),
		},
	}
}

func (r *DHCPv6ServerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *DHCPv6ServerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *DHCPv6ServerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *DHCPv6ServerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *DHCPv6ServerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *DHCPv6ServerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ DHCPv6 static mapping

type DHCPv6StaticMappingModel struct {
	Interface   types.String `tfsdk:"interface"`
	DUID        types.String `tfsdk:"duid"`
	IPAddress   types.String `tfsdk:"ip_address"`
	Hostname    types.String `tfsdk:"hostname"`
	Description types.String `tfsdk:"description"`
	Apply       types.Bool   `tfsdk:"apply"`
}

func (m *DHCPv6StaticMappingModel) set(s pfsense.DHCPv6StaticMapping) {
	m.Interface, m.DUID = types.StringValue(s.Interface), types.StringValue(s.DUID)
	m.IPAddress, m.Hostname, m.Description = stringOrNull(s.IPAddress), stringOrNull(s.Hostname), stringOrNull(s.Description)
}

type DHCPv6StaticMappingResource struct {
	ciCore[DHCPv6StaticMappingModel]
}

var _ resource.ResourceWithImportState = (*DHCPv6StaticMappingResource)(nil)

func NewDHCPv6StaticMappingResource() resource.Resource { //nolint:ireturn
	return &DHCPv6StaticMappingResource{ciCore[DHCPv6StaticMappingModel]{
		what: "dhcpv6 static mapping",
		read: func(ctx context.Context, c *pfsense.Client, m *DHCPv6StaticMappingModel, _ *diag.Diagnostics) error {
			s, err := c.GetDHCPv6StaticMapping(ctx, m.Interface.ValueString(), m.DUID.ValueString())
			if err == nil {
				m.set(*s)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *DHCPv6StaticMappingModel, _ *diag.Diagnostics) error {
			s, err := c.SetDHCPv6StaticMapping(ctx, pfsense.DHCPv6StaticMapping{Interface: m.Interface.ValueString(),
				DUID: m.DUID.ValueString(), IPAddress: m.IPAddress.ValueString(), Hostname: m.Hostname.ValueString(),
				Description: m.Description.ValueString()})
			if err == nil {
				m.set(*s)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *DHCPv6StaticMappingModel) error {
			return c.DeleteDHCPv6StaticMapping(ctx, m.Interface.ValueString(), m.DUID.ValueString())
		},
		apply: func(ctx context.Context, c *pfsense.Client, m *DHCPv6StaticMappingModel) error {
			return c.ApplyDHCPv6Changes(ctx, m.Interface.ValueString())
		},
		applyOn: func(m *DHCPv6StaticMappingModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *DHCPv6StaticMappingResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dhcpv6_staticmapping"
}

func (r *DHCPv6StaticMappingResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	key := ciKey("DUID of the client, hex bytes separated by ':' (Status > DHCPv6 Leases shows it).")

	resp.Schema = schema.Schema{
		Description: "DHCPv6 static mapping (reservation by DUID). With 'Register DHCP static mappings' on in the DNS " +
			"Forwarder, the hostname also gets an AAAA record, so host aliases using it pick up the IPv6 address.",
		MarkdownDescription: "DHCPv6 static mapping (reservation by DUID). With *Register DHCP static mappings* on in the " +
			"DNS Forwarder, the hostname also gets an AAAA record, so host aliases using it pick up the IPv6 address." +
			privilegesMarkdown(pfsense.DHCPv6StaticMapping{}),
		Attributes: map[string]schema.Attribute{
			"interface":   ciKey("Interface: 'lan', 'opt1' ..."),
			"duid":        key,
			"ip_address":  ciOpt("IPv6 address, or a suffix such as '::1:10' on a track6 interface."),
			"hostname":    ciOpt("Hostname (no domain)."),
			"description": ciOpt(descriptionDescription),
			"apply":       ciApply(),
		},
	}
}

func (r *DHCPv6StaticMappingResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *DHCPv6StaticMappingResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *DHCPv6StaticMappingResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *DHCPv6StaticMappingResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *DHCPv6StaticMappingResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

// ImportState takes "<interface>,<duid>".
func (r *DHCPv6StaticMappingResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	iface, duid, ok := strings.Cut(req.ID, ",")
	if !ok || iface == "" || duid == "" {
		resp.Diagnostics.AddError("Unexpected Import Identifier", fmt.Sprintf("expected <interface>,<duid>, got %q", req.ID))

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), iface)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("duid"), duid)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ System IPv6 networking options

type SystemIPv6Model struct {
	AllowIPv6    types.Bool `tfsdk:"allow_ipv6"`
	PreferIPv4   types.Bool `tfsdk:"prefer_ipv4"`
	NoLocalDNSv6 types.Bool `tfsdk:"no_local_ipv6_dns_record"`
	Apply        types.Bool `tfsdk:"apply"`
}

func (m *SystemIPv6Model) set(s pfsense.SystemIPv6) {
	m.AllowIPv6, m.PreferIPv4, m.NoLocalDNSv6 = types.BoolValue(s.AllowIPv6), types.BoolValue(s.PreferIPv4), types.BoolValue(s.NoLocalIPv6DNSName)
}

type SystemIPv6Resource struct{ ciCore[SystemIPv6Model] }

var _ resource.ResourceWithImportState = (*SystemIPv6Resource)(nil)

func NewSystemIPv6Resource() resource.Resource { //nolint:ireturn
	return &SystemIPv6Resource{ciCore[SystemIPv6Model]{
		what: "system ipv6 settings",
		read: func(ctx context.Context, c *pfsense.Client, m *SystemIPv6Model, _ *diag.Diagnostics) error {
			s, err := c.GetSystemIPv6(ctx)
			if err == nil {
				m.set(*s)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *SystemIPv6Model, _ *diag.Diagnostics) error {
			s, err := c.SetSystemIPv6(ctx, pfsense.SystemIPv6{AllowIPv6: m.AllowIPv6.ValueBool(), PreferIPv4: m.PreferIPv4.ValueBool(),
				NoLocalIPv6DNSName: m.NoLocalDNSv6.ValueBool()}, m.Apply.ValueBool())
			if err == nil {
				m.set(*s)
			}

			return err
		},
		applyOn: func(*SystemIPv6Model) bool { return false }, // the write reloads the filter itself
	}}
}

func (r *SystemIPv6Resource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_system_ipv6"
}

func (r *SystemIPv6Resource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "IPv6 options of System > Advanced > Networking. There is one per pfSense: import it with id 'system'. " +
			"With allow_ipv6 off, the firewall blocks all IPv6 traffic. Destroying only removes it from Terraform.",
		MarkdownDescription: "IPv6 options of System > Advanced > Networking. There is one per pfSense: import it with id " +
			"`system`. With `allow_ipv6` off, the firewall blocks all IPv6 traffic. Destroying only removes it from Terraform." +
			privilegesMarkdown(pfsense.SystemIPv6{}),
		Attributes: map[string]schema.Attribute{
			"allow_ipv6":               ciBool("Allow IPv6 traffic through the firewall (the rules still decide what passes).", false),
			"prefer_ipv4":              ciBool("pfSense itself prefers IPv4 when a name has both A and AAAA records.", false),
			"no_local_ipv6_dns_record": ciBool("Don't create an IPv6 DNS record for pfSense's own hostname.", false),
			"apply":                    ciApply(),
		},
	}
}

func (r *SystemIPv6Resource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *SystemIPv6Resource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *SystemIPv6Resource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *SystemIPv6Resource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *SystemIPv6Resource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *SystemIPv6Resource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	if req.ID != "system" {
		resp.Diagnostics.AddError("Unexpected Import Identifier", fmt.Sprintf("use id 'system', got %q", req.ID))

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}
