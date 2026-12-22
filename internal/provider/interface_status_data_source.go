package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*InterfaceStatusDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*InterfaceStatusDataSource)(nil)
)

func NewInterfaceStatusDataSource() datasource.DataSource { //nolint:ireturn
	return &InterfaceStatusDataSource{}
}

type InterfaceStatusDataSource struct {
	client *pfsense.Client
}

type InterfaceStatusModel struct {
	Name          types.String `tfsdk:"name"`
	Device        types.String `tfsdk:"device"`
	Status        types.String `tfsdk:"status"`
	MACAddress    types.String `tfsdk:"mac_address"`
	IPv4Address   types.String `tfsdk:"ipv4_address"`
	IPv4Prefix    types.String `tfsdk:"ipv4_prefix"`
	IPv4Gateway   types.String `tfsdk:"ipv4_gateway"`
	IPv6Address   types.String `tfsdk:"ipv6_address"`
	IPv6Prefix    types.String `tfsdk:"ipv6_prefix"`
	IPv6LinkLocal types.String `tfsdk:"ipv6_link_local"`
	IPv6Gateway   types.String `tfsdk:"ipv6_gateway"`
}

func (d *InterfaceStatusDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_interface_status", req.ProviderTypeName)
}

func (d *InterfaceStatusDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	out := func(description string) schema.StringAttribute {
		return schema.StringAttribute{Description: description + " Empty when there is none.", Computed: true}
	}

	resp.Schema = schema.Schema{
		Description: "Live status of one interface, as Status > Interfaces shows it (addresses it has right now, " +
			"e.g. the WAN address from the ISP). Read on every plan; changes nothing.",
		MarkdownDescription: "Live status of one interface, as Status > Interfaces shows it (addresses it has right now, " +
			"e.g. the WAN address from the ISP). Read on every plan; changes nothing." +
			privilegesMarkdown(pfsense.InterfaceStatus{}, true),
		Attributes: map[string]schema.Attribute{
			"name":            schema.StringAttribute{Description: "Interface name: 'wan', 'lan', 'optN'.", Required: true},
			"device":          out("Network device, e.g. 'igb0'."),
			"status":          out("Link status: 'up', 'down', 'no carrier' ..."),
			"mac_address":     out("MAC address."),
			"ipv4_address":    out("Current IPv4 address."),
			"ipv4_prefix":     out("Current IPv4 prefix length."),
			"ipv4_gateway":    out("Current IPv4 gateway."),
			"ipv6_address":    out("Current global IPv6 address."),
			"ipv6_prefix":     out("Current IPv6 prefix length."),
			"ipv6_link_local": out("IPv6 link-local address (fe80::...), without the %scope."),
			"ipv6_gateway":    out("Current IPv6 gateway."),
		},
	}
}

func (d *InterfaceStatusDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *InterfaceStatusDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data InterfaceStatusModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	s, err := d.client.GetInterfaceStatus(ctx, data.Name.ValueString())
	if addError(&resp.Diagnostics, "Unable to get interface status", err) {
		return
	}

	data.Device, data.Status, data.MACAddress = types.StringValue(s.Device), types.StringValue(s.Status), types.StringValue(s.MACAddress)
	data.IPv4Address, data.IPv4Prefix, data.IPv4Gateway = types.StringValue(s.IPv4Address), types.StringValue(s.IPv4Prefix), types.StringValue(s.IPv4Gateway)
	data.IPv6Address, data.IPv6Prefix = types.StringValue(s.IPv6Address), types.StringValue(s.IPv6Prefix)
	data.IPv6LinkLocal, data.IPv6Gateway = types.StringValue(s.IPv6LinkLocal), types.StringValue(s.IPv6Gateway)

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
