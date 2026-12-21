package provider

import (
	"context"
	"fmt"
	"slices"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*FirewallNATPortForwardsDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*FirewallNATPortForwardsDataSource)(nil)
)

func NewFirewallNATPortForwardsDataSource() datasource.DataSource { //nolint:ireturn
	return &FirewallNATPortForwardsDataSource{}
}

type FirewallNATPortForwardsDataSource struct {
	client *pfsense.Client
}

func (d *FirewallNATPortForwardsDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_nat_port_forwards", req.ProviderTypeName)
}

func (d *FirewallNATPortForwardsDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	descriptions := FirewallNATPortForwardModel{}.descriptions()
	attrTypes := FirewallNATPortForwardModel{}.AttrTypes()

	names := make([]string, 0, len(attrTypes))
	for name := range attrTypes {
		names = append(names, name)
	}

	slices.Sort(names)

	attributes := make(map[string]schema.Attribute, len(names))
	for _, name := range names {
		if attrTypes[name] == types.BoolType {
			attributes[name] = schema.BoolAttribute{
				Description:         descriptions[name].Description,
				MarkdownDescription: descriptions[name].MarkdownDescription,
				Computed:            true,
			}

			continue
		}

		attributes[name] = schema.StringAttribute{
			Description:         descriptions[name].Description,
			MarkdownDescription: descriptions[name].MarkdownDescription,
			Computed:            true,
		}
	}

	resp.Schema = schema.Schema{
		Description:         "Retrieves all firewall NAT port forwards, in rule order.",
		MarkdownDescription: "Retrieves all firewall NAT [port forwards](https://docs.netgate.com/pfsense/en/latest/nat/port-forwards.html), in rule order." + privilegesMarkdown(pfsense.NATPortForward{}, true),
		Attributes: map[string]schema.Attribute{
			"all": schema.ListNestedAttribute{
				Description: "All port forwards.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: attributes,
				},
			},
		},
	}
}

func (d *FirewallNATPortForwardsDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *FirewallNATPortForwardsDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data FirewallNATPortForwardsModel

	rules, err := d.client.GetNATPortForwards(ctx)
	if addError(&resp.Diagnostics, "Unable to get port forwards", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *rules)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
