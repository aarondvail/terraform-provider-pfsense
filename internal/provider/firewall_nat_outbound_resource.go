package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*FirewallNATOutboundResource)(nil)
	_ resource.ResourceWithConfigure   = (*FirewallNATOutboundResource)(nil)
	_ resource.ResourceWithImportState = (*FirewallNATOutboundResource)(nil)
)

type FirewallNATOutboundResourceModel struct {
	Mode  types.String `tfsdk:"mode"`
	Rules types.List   `tfsdk:"rules"`
	Apply types.Bool   `tfsdk:"apply"`
}

type FirewallNATOutboundRuleModel struct {
	Interface       types.String `tfsdk:"interface"`
	IPProtocol      types.String `tfsdk:"ip_protocol"`
	Protocol        types.String `tfsdk:"protocol"`
	Source          types.String `tfsdk:"source"`
	SourcePort      types.String `tfsdk:"source_port"`
	Destination     types.String `tfsdk:"destination"`
	DestinationNot  types.Bool   `tfsdk:"destination_not"`
	DestinationPort types.String `tfsdk:"destination_port"`
	Target          types.String `tfsdk:"target"`
	TargetSubnet    types.String `tfsdk:"target_subnet"`
	NATPort         types.String `tfsdk:"nat_port"`
	StaticNATPort   types.Bool   `tfsdk:"static_nat_port"`
	NoNAT           types.Bool   `tfsdk:"no_nat"`
	EIMNAT          types.Bool   `tfsdk:"eim_nat"`
	PoolOptions     types.String `tfsdk:"pool_options"`
	SourceHashKey   types.String `tfsdk:"source_hash_key"`
	Description     types.String `tfsdk:"description"`
	Disabled        types.Bool   `tfsdk:"disabled"`
	NoSync          types.Bool   `tfsdk:"no_sync"`
}

func (FirewallNATOutboundRuleModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"interface":        types.StringType,
		"ip_protocol":      types.StringType,
		"protocol":         types.StringType,
		"source":           types.StringType,
		"source_port":      types.StringType,
		"destination":      types.StringType,
		"destination_not":  types.BoolType,
		"destination_port": types.StringType,
		"target":           types.StringType,
		"target_subnet":    types.StringType,
		"nat_port":         types.StringType,
		"static_nat_port":  types.BoolType,
		"no_nat":           types.BoolType,
		"eim_nat":          types.BoolType,
		"pool_options":     types.StringType,
		"source_hash_key":  types.StringType,
		"description":      types.StringType,
		"disabled":         types.BoolType,
		"no_sync":          types.BoolType,
	}
}

func (m *FirewallNATOutboundRuleModel) Set(rule pfsense.NATOutboundRule) {
	m.Interface = types.StringValue(rule.Interface)
	m.IPProtocol = stringOrNull(rule.IPProtocol)
	m.Protocol = stringOrNull(rule.Protocol)
	m.Source = types.StringValue(rule.Source)
	m.SourcePort = stringOrNull(rule.SourcePort)
	m.Destination = types.StringValue(rule.Destination)
	m.DestinationNot = types.BoolValue(rule.DestinationNot)
	m.DestinationPort = stringOrNull(rule.DestinationPort)
	m.Target = stringOrNull(rule.Target)
	m.TargetSubnet = stringOrNull(rule.TargetSubnet)
	m.NATPort = stringOrNull(rule.NATPort)
	m.StaticNATPort = types.BoolValue(rule.StaticNATPort)
	m.NoNAT = types.BoolValue(rule.NoNAT)
	m.EIMNAT = types.BoolValue(rule.EIMNAT)
	m.PoolOptions = stringOrNull(rule.PoolOptions)
	m.SourceHashKey = stringOrNull(rule.SourceHashKey)
	m.Description = stringOrNull(rule.Description)
	m.Disabled = types.BoolValue(rule.Disabled)
	m.NoSync = types.BoolValue(rule.NoSync)
}

func (m FirewallNATOutboundRuleModel) Value() pfsense.NATOutboundRule {
	return pfsense.NATOutboundRule{
		Interface:       m.Interface.ValueString(),
		IPProtocol:      m.IPProtocol.ValueString(),
		Protocol:        m.Protocol.ValueString(),
		Source:          m.Source.ValueString(),
		SourcePort:      m.SourcePort.ValueString(),
		Destination:     m.Destination.ValueString(),
		DestinationNot:  m.DestinationNot.ValueBool(),
		DestinationPort: m.DestinationPort.ValueString(),
		Target:          m.Target.ValueString(),
		TargetSubnet:    m.TargetSubnet.ValueString(),
		NATPort:         m.NATPort.ValueString(),
		StaticNATPort:   m.StaticNATPort.ValueBool(),
		NoNAT:           m.NoNAT.ValueBool(),
		EIMNAT:          m.EIMNAT.ValueBool(),
		PoolOptions:     m.PoolOptions.ValueString(),
		SourceHashKey:   m.SourceHashKey.ValueString(),
		Description:     m.Description.ValueString(),
		Disabled:        m.Disabled.ValueBool(),
		NoSync:          m.NoSync.ValueBool(),
	}
}

func (m *FirewallNATOutboundResourceModel) Set(ctx context.Context, out pfsense.NATOutbound) diag.Diagnostics {
	m.Mode = types.StringValue(out.Mode)

	rules := make([]FirewallNATOutboundRuleModel, 0, len(out.Rules))
	for _, rule := range out.Rules {
		var ruleModel FirewallNATOutboundRuleModel
		ruleModel.Set(rule)
		rules = append(rules, ruleModel)
	}

	value, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: FirewallNATOutboundRuleModel{}.AttrTypes()}, rules)
	m.Rules = value

	return diags
}

func (m FirewallNATOutboundResourceModel) Value(ctx context.Context, out *pfsense.NATOutbound) diag.Diagnostics {
	var diags diag.Diagnostics

	out.Mode = m.Mode.ValueString()

	var rules []FirewallNATOutboundRuleModel
	if !m.Rules.IsNull() && !m.Rules.IsUnknown() {
		diags.Append(m.Rules.ElementsAs(ctx, &rules, false)...)
	}

	out.Rules = make([]pfsense.NATOutboundRule, 0, len(rules))
	for _, rule := range rules {
		out.Rules = append(out.Rules, rule.Value())
	}

	return diags
}

func NewFirewallNATOutboundResource() resource.Resource { //nolint:ireturn
	return &FirewallNATOutboundResource{}
}

type FirewallNATOutboundResource struct {
	client *pfsense.Client
}

func (r *FirewallNATOutboundResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_nat_outbound", req.ProviderTypeName)
}

func outboundString(description string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{
		Description: description,
		Optional:    true,
		Validators:  append([]validator.String{stringvalidator.LengthAtLeast(1)}, validators...),
	}
}

func outboundBool(description string) schema.BoolAttribute {
	return schema.BoolAttribute{
		Description: description,
		Optional:    true,
		Computed:    true,
		Default:     booldefault.StaticBool(false),
	}
}

func (r *FirewallNATOutboundResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Firewall outbound NAT: the mode and the complete, ordered list of outbound (source NAT) rules. " +
			"Only one of these should exist per pfSense. Rules are matched top to bottom, so list order matters. " +
			"Destroying this resource only removes it from Terraform; pfSense keeps its outbound NAT.",
		MarkdownDescription: "Firewall [outbound NAT](https://docs.netgate.com/pfsense/en/latest/nat/outbound.html): the mode " +
			"and the complete, ordered list of outbound (source NAT) rules. Only one of these should exist per pfSense. Rules " +
			"are matched top to bottom, so list order matters. Destroying this resource only removes it from Terraform; " +
			"pfSense keeps its outbound NAT." + privilegesMarkdown(pfsense.NATOutbound{}),
		Attributes: map[string]schema.Attribute{
			"mode": schema.StringAttribute{
				Description:         "Outbound NAT mode: 'automatic', 'hybrid' (rules below, then automatic ones), 'advanced' (manual, rules below only) or 'disabled'.",
				MarkdownDescription: "Outbound NAT mode: `automatic`, `hybrid` (rules below, then automatic ones), `advanced` (manual, rules below only) or `disabled`.",
				Required:            true,
				Validators:          []validator.String{stringvalidator.OneOf(pfsense.NATOutboundModes...)},
			},
			"rules": schema.ListNestedAttribute{
				Description: "Outbound NAT rules, in match order. Ignored by pfSense in 'automatic' and 'disabled' mode, but still stored.",
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.ObjectType{AttrTypes: FirewallNATOutboundRuleModel{}.AttrTypes()}, []attr.Value{})),
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"interface": schema.StringAttribute{
							Description: "Interface the traffic leaves on, by pfSense name ('wan', 'opt4', 'enc0' for IPsec, 'openvpn').",
							Required:    true,
							Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"ip_protocol": outboundString("Address family: 'inet', 'inet6' or 'inet46'. Unset matches pfSense's default for the rule.",
							stringvalidator.OneOf(pfsense.NATOutboundIPProtocols...)),
						"protocol": outboundString("Protocol, such as 'tcp', 'udp', 'tcp/udp' or 'esp'. Unset for any."),
						"source": schema.StringAttribute{
							Description: "Source: 'any', a CIDR, an alias or a pfSense network name.",
							Required:    true,
							Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"source_port": outboundString("Source port or range. Unset for any."),
						"destination": schema.StringAttribute{
							Description: "Destination: 'any' (default), a CIDR or an alias.",
							Optional:    true,
							Computed:    true,
							Default:     stringdefault.StaticString(pfsense.NATPortForwardAddressAny),
							Validators:  []validator.String{stringvalidator.LengthAtLeast(1)},
						},
						"destination_not":  outboundBool("Invert the destination match. Defaults to false."),
						"destination_port": outboundString("Destination port or range. Unset for any."),
						"target": outboundString("Translation address: an interface address name ('wanip', 'opt4ip'), an IP, a subnet, " +
							"an alias or a virtual IP. Unset with no_nat."),
						"target_subnet":   outboundString("Translation subnet bits when target is a network."),
						"nat_port":        outboundString("Translation source port or range."),
						"static_nat_port": outboundBool("Keep the source port unchanged (static port). Defaults to false."),
						"no_nat":          outboundBool("Do not NAT matching traffic. Defaults to false."),
						"eim_nat":         outboundBool("Endpoint-independent mapping. Defaults to false."),
						"pool_options":    outboundString("Pool option for a network or alias target, such as 'round-robin' or 'source-hash'."),
						"source_hash_key": outboundString("Source hash key ('0x' and 32 hex digits) for the source-hash pool option."),
						"description":     outboundString(descriptionDescription),
						"disabled":        outboundBool("Disable the rule. Defaults to false."),
						"no_sync":         outboundBool("Do not sync the rule to a CARP peer. Defaults to false."),
					},
				},
			},
			"apply": schema.BoolAttribute{
				Description:         applyDescription,
				MarkdownDescription: applyMarkdownDescription,
				Computed:            true,
				Optional:            true,
				Default:             booldefault.StaticBool(defaultApply),
			},
		},
	}
}

func (r *FirewallNATOutboundResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *FirewallNATOutboundResource) write(ctx context.Context, data *FirewallNATOutboundResourceModel, diags *diag.Diagnostics) {
	var req pfsense.NATOutbound
	diags.Append(data.Value(ctx, &req)...)

	if diags.HasError() {
		return
	}

	out, err := r.client.SetNATOutbound(ctx, req)
	if addError(diags, "Error saving outbound NAT", err) {
		return
	}

	diags.Append(data.Set(ctx, *out)...)
}

func (r *FirewallNATOutboundResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data FirewallNATOutboundResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	r.write(ctx, &data, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		addWarning(&resp.Diagnostics, "Error applying outbound NAT", r.client.ApplyNATOutboundChanges(ctx))
	}
}

func (r *FirewallNATOutboundResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data FirewallNATOutboundResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.GetNATOutbound(ctx)
	if addError(&resp.Diagnostics, "Error reading outbound NAT", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *out)...)

	if data.Apply.IsNull() {
		data.Apply = types.BoolValue(defaultApply)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *FirewallNATOutboundResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data, state FirewallNATOutboundResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Only the apply flag changed (typical right after an import): nothing to send to pfSense.
	if data.Mode.Equal(state.Mode) && data.Rules.Equal(state.Rules) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

		return
	}

	r.write(ctx, &data, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		addWarning(&resp.Diagnostics, "Error applying outbound NAT", r.client.ApplyNATOutboundChanges(ctx))
	}
}

// Delete forgets the resource without touching pfSense: removing every outbound NAT rule because a Terraform
// resource went away would cut off traffic.
func (r *FirewallNATOutboundResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.State.RemoveResource(ctx)
}

func (r *FirewallNATOutboundResource) ImportState(ctx context.Context, _ resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}
