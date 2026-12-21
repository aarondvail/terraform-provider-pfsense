package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ datasource.DataSource              = (*DNSForwarderHostOverridesDataSource)(nil)
	_ datasource.DataSourceWithConfigure = (*DNSForwarderHostOverridesDataSource)(nil)
)

func NewDNSForwarderHostOverridesDataSource() datasource.DataSource { //nolint:ireturn
	return &DNSForwarderHostOverridesDataSource{}
}

type DNSForwarderHostOverridesDataSource struct {
	client *pfsense.Client
}

func (d *DNSForwarderHostOverridesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_dnsforwarder_hostoverrides", req.ProviderTypeName)
}

func (d *DNSForwarderHostOverridesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Retrieves all DNS forwarder host overrides. Hosts for which the forwarder's standard DNS lookup process should be overridden and a specific IPv4 or IPv6 address should automatically be returned by the forwarder.",
		MarkdownDescription: "Retrieves all DNS forwarder [host overrides](https://docs.netgate.com/pfsense/en/latest/services/dns/forwarder-host-overrides.html). Hosts for which the forwarder's standard DNS lookup process should be overridden and a specific IPv4 or IPv6 address should automatically be returned by the forwarder." + privilegesMarkdown(pfsense.DNSForwarderHostOverride{}, true),
		Attributes: map[string]schema.Attribute{
			"all": schema.ListNestedAttribute{
				Description: "All host overrides.",
				Computed:    true,
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"host": schema.StringAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["host"].Description,
							Computed:    true,
						},
						"domain": schema.StringAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["domain"].Description,
							Computed:    true,
						},
						"ip_address": schema.StringAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["ip_address"].Description,
							Computed:    true,
						},
						"description": schema.StringAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["description"].Description,
							Computed:    true,
						},
						"fqdn": schema.StringAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["fqdn"].Description,
							Computed:    true,
						},
						"aliases": schema.ListNestedAttribute{
							Description: DNSForwarderHostOverrideModel{}.descriptions()["aliases"].Description,
							Computed:    true,
							NestedObject: schema.NestedAttributeObject{
								Attributes: map[string]schema.Attribute{
									"host": schema.StringAttribute{
										Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["host"].Description,
										Computed:    true,
									},
									"domain": schema.StringAttribute{
										Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["domain"].Description,
										Computed:    true,
									},
									"description": schema.StringAttribute{
										Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["description"].Description,
										Computed:    true,
									},
								},
							},
						},
					},
				},
			},
		},
	}
}

func (d *DNSForwarderHostOverridesDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	client, ok := configureDataSourceClient(req, resp)
	if !ok {
		return
	}

	d.client = client
}

func (d *DNSForwarderHostOverridesDataSource) Read(ctx context.Context, _ datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data DNSForwarderHostOverridesModel

	hostOverrides, err := d.client.GetDNSForwarderHostOverrides(ctx)
	if addError(&resp.Diagnostics, "Unable to get host overrides", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *hostOverrides)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
