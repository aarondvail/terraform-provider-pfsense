package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework-validators/int64validator"
	"github.com/hashicorp/terraform-plugin-framework-validators/listvalidator"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

type GatewayGroupModel struct {
	Name               types.String `tfsdk:"name"`
	Members            types.List   `tfsdk:"members"`
	Trigger            types.String `tfsdk:"trigger"`
	KeepFailoverStates types.String `tfsdk:"keep_failover_states"`
	Description        types.String `tfsdk:"description"`
	Apply              types.Bool   `tfsdk:"apply"`
}

type GatewayGroupMemberModel struct {
	Gateway   types.String `tfsdk:"gateway"`
	Tier      types.Int64  `tfsdk:"tier"`
	VirtualIP types.String `tfsdk:"virtual_ip"`
}

func (GatewayGroupMemberModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{"gateway": types.StringType, "tier": types.Int64Type, "virtual_ip": types.StringType}
}

func (m *GatewayGroupModel) set(ctx context.Context, g pfsense.GatewayGroup, d *diag.Diagnostics) {
	m.Name, m.Trigger = types.StringValue(g.Name), types.StringValue(g.Trigger)
	m.KeepFailoverStates, m.Description = stringOrNull(g.KeepFailoverStates), stringOrNull(g.Description)

	members := make([]GatewayGroupMemberModel, 0, len(g.Members))
	for _, x := range g.Members {
		members = append(members, GatewayGroupMemberModel{Gateway: types.StringValue(x.Gateway), Tier: types.Int64Value(int64(x.Tier)),
			VirtualIP: types.StringValue(x.VirtualIP)})
	}

	v, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: GatewayGroupMemberModel{}.AttrTypes()}, members)
	d.Append(diags...)
	m.Members = v
}

func (m GatewayGroupModel) value(ctx context.Context, d *diag.Diagnostics) pfsense.GatewayGroup {
	g := pfsense.GatewayGroup{Name: m.Name.ValueString(), Trigger: m.Trigger.ValueString(),
		KeepFailoverStates: m.KeepFailoverStates.ValueString(), Description: m.Description.ValueString()}

	var members []GatewayGroupMemberModel
	d.Append(m.Members.ElementsAs(ctx, &members, false)...)

	for _, x := range members {
		g.Members = append(g.Members, pfsense.GatewayGroupMember{Gateway: x.Gateway.ValueString(), Tier: int(x.Tier.ValueInt64()),
			VirtualIP: x.VirtualIP.ValueString()})
	}

	return g
}

type GatewayGroupResource struct{ ciCore[GatewayGroupModel] }

var _ resource.ResourceWithImportState = (*GatewayGroupResource)(nil)

func NewGatewayGroupResource() resource.Resource { //nolint:ireturn
	return &GatewayGroupResource{ciCore[GatewayGroupModel]{
		what: "gateway group",
		read: func(ctx context.Context, c *pfsense.Client, m *GatewayGroupModel, d *diag.Diagnostics) error {
			g, err := c.GetGatewayGroup(ctx, m.Name.ValueString())
			if err == nil {
				m.set(ctx, *g, d)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *GatewayGroupModel, d *diag.Diagnostics) error {
			g, err := c.SetGatewayGroup(ctx, m.value(ctx, d))
			if err == nil {
				m.set(ctx, *g, d)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *GatewayGroupModel) error {
			return c.DeleteGatewayGroup(ctx, m.Name.ValueString())
		},
		apply: func(ctx context.Context, c *pfsense.Client, _ *GatewayGroupModel) error {
			return c.ApplyGatewayGroupChanges(ctx)
		},
		applyOn: func(m *GatewayGroupModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *GatewayGroupResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gateway_group"
}

func (r *GatewayGroupResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Gateway group (System > Routing > Gateway Groups): failover or load balancing between gateways. " +
			"Use its name as a firewall rule's gateway. Members on the same tier share load; a higher tier is used only " +
			"when every lower tier is out. Deleting is refused while a rule, route, the default gateway or a VPN uses it.",
		MarkdownDescription: "Gateway group (System > Routing > Gateway Groups): failover or load balancing between " +
			"gateways. Use its name as a firewall rule's `gateway`. Members on the same tier share load; a higher tier is " +
			"used only when every lower tier is out. Deleting is refused while a rule, route, the default gateway or a VPN " +
			"uses it." + privilegesMarkdown(pfsense.GatewayGroup{}),
		Attributes: map[string]schema.Attribute{
			"name": ciKey("Group name: letters, digits and _ (up to 31). Can't be the name of a gateway."),
			"members": schema.ListNestedAttribute{
				Description: "Member gateways with their tier.",
				Required:    true,
				Validators:  []validator.List{listvalidator.SizeAtLeast(1)},
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"gateway": ciReq("Gateway name, e.g. 'PIASWEDEN_VPNV4'."),
					"tier": schema.Int64Attribute{Description: "Tier 1-5: 1 is used first.", Required: true,
						Validators: []validator.Int64{int64validator.Between(1, 5)}},
					"virtual_ip": schema.StringAttribute{Description: "Address used when the group is a VPN or DynDNS endpoint: " +
						"'address' (default, the interface address) or a virtual IP.", Optional: true, Computed: true,
						Default: stringdefault.StaticString("address")},
				}},
			},
			"trigger": ciDefault("When a member is taken out: 'down' (default), 'downloss', 'downlatency' or 'downlosslatency'.",
				"down", stringvalidator.OneOf(pfsense.GatewayGroupTriggers...)),
			"keep_failover_states": ciOpt("On recovery of a higher-priority gateway: 'keep' or 'kill' states made on the backup. Unset = global setting.",
				stringvalidator.OneOf("keep", "kill")),
			"description": ciOpt(descriptionDescription),
			"apply":       ciApply(),
		},
	}
}

func (r *GatewayGroupResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *GatewayGroupResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *GatewayGroupResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *GatewayGroupResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *GatewayGroupResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *GatewayGroupResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}
