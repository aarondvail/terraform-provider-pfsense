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
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*FirewallFilterRulesResource)(nil)
	_ resource.ResourceWithConfigure   = (*FirewallFilterRulesResource)(nil)
	_ resource.ResourceWithImportState = (*FirewallFilterRulesResource)(nil)
)

type FirewallFilterRulesResourceModel struct {
	Interface types.String `tfsdk:"interface"`
	Rules     types.List   `tfsdk:"rules"`
	Apply     types.Bool   `tfsdk:"apply"`
}

type FirewallFilterRuleModel struct {
	Type            types.String `tfsdk:"type"`
	Interfaces      types.String `tfsdk:"interfaces"`
	IPProtocol      types.String `tfsdk:"ip_protocol"`
	Protocol        types.String `tfsdk:"protocol"`
	ICMPType        types.String `tfsdk:"icmp_type"`
	Source          types.String `tfsdk:"source"`
	SourceNot       types.Bool   `tfsdk:"source_not"`
	SourcePort      types.String `tfsdk:"source_port"`
	Destination     types.String `tfsdk:"destination"`
	DestinationNot  types.Bool   `tfsdk:"destination_not"`
	DestinationPort types.String `tfsdk:"destination_port"`
	Gateway         types.String `tfsdk:"gateway"`
	Description     types.String `tfsdk:"description"`
	Disabled        types.Bool   `tfsdk:"disabled"`
	Log             types.Bool   `tfsdk:"log"`
	Tag             types.String `tfsdk:"tag"`
	Tagged          types.String `tfsdk:"tagged"`
	StateType       types.String `tfsdk:"state_type"`
	Schedule        types.String `tfsdk:"schedule"`
	Direction       types.String `tfsdk:"direction"`
	Quick           types.Bool   `tfsdk:"quick"`
}

func (FirewallFilterRuleModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"type": types.StringType, "interfaces": types.StringType, "ip_protocol": types.StringType,
		"protocol": types.StringType, "icmp_type": types.StringType, "source": types.StringType,
		"source_not": types.BoolType, "source_port": types.StringType, "destination": types.StringType,
		"destination_not": types.BoolType, "destination_port": types.StringType, "gateway": types.StringType,
		"description": types.StringType, "disabled": types.BoolType, "log": types.BoolType, "tag": types.StringType,
		"tagged": types.StringType, "state_type": types.StringType, "schedule": types.StringType,
		"direction": types.StringType, "quick": types.BoolType,
	}
}

func (m *FirewallFilterRuleModel) Set(rule pfsense.FirewallFilterRule, floating bool) {
	m.Type = types.StringValue(rule.Type)
	m.Interfaces = types.StringNull()

	if floating {
		m.Interfaces = stringOrNull(rule.Interface)
	}

	m.IPProtocol = stringOrNull(rule.IPProtocol)
	m.Protocol = stringOrNull(rule.Protocol)
	m.ICMPType = stringOrNull(rule.ICMPType)
	m.Source = types.StringValue(rule.Source)
	m.SourceNot = types.BoolValue(rule.SourceNot)
	m.SourcePort = stringOrNull(rule.SourcePort)
	m.Destination = types.StringValue(rule.Destination)
	m.DestinationNot = types.BoolValue(rule.DestinationNot)
	m.DestinationPort = stringOrNull(rule.DestinationPort)
	m.Gateway = stringOrNull(rule.Gateway)
	m.Description = stringOrNull(rule.Description)
	m.Disabled = types.BoolValue(rule.Disabled)
	m.Log = types.BoolValue(rule.Log)
	m.Tag = stringOrNull(rule.Tag)
	m.Tagged = stringOrNull(rule.Tagged)
	m.StateType = stringOrNull(rule.StateType)
	m.Schedule = stringOrNull(rule.Schedule)
	m.Direction = stringOrNull(rule.Direction)
	m.Quick = types.BoolValue(rule.Quick)
}

func (m FirewallFilterRuleModel) Value() pfsense.FirewallFilterRule {
	return pfsense.FirewallFilterRule{
		Type: m.Type.ValueString(), Interface: m.Interfaces.ValueString(), IPProtocol: m.IPProtocol.ValueString(),
		Protocol: m.Protocol.ValueString(), ICMPType: m.ICMPType.ValueString(), Source: m.Source.ValueString(),
		SourceNot: m.SourceNot.ValueBool(), SourcePort: m.SourcePort.ValueString(),
		Destination: m.Destination.ValueString(), DestinationNot: m.DestinationNot.ValueBool(),
		DestinationPort: m.DestinationPort.ValueString(), Gateway: m.Gateway.ValueString(),
		Description: m.Description.ValueString(), Disabled: m.Disabled.ValueBool(), Log: m.Log.ValueBool(),
		Tag: m.Tag.ValueString(), Tagged: m.Tagged.ValueString(), StateType: m.StateType.ValueString(),
		Schedule: m.Schedule.ValueString(), Direction: m.Direction.ValueString(), Quick: m.Quick.ValueBool(),
	}
}

func (m *FirewallFilterRulesResourceModel) Set(ctx context.Context, rs pfsense.FirewallFilterRules) diag.Diagnostics {
	m.Interface = types.StringValue(rs.Group)
	floating := rs.Group == pfsense.FirewallFilterFloating

	rules := make([]FirewallFilterRuleModel, 0, len(rs.Rules))
	for _, rule := range rs.Rules {
		var ruleModel FirewallFilterRuleModel
		ruleModel.Set(rule, floating)
		rules = append(rules, ruleModel)
	}

	value, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: FirewallFilterRuleModel{}.AttrTypes()}, rules)
	m.Rules = value

	return diags
}

func (m FirewallFilterRulesResourceModel) Value(ctx context.Context, rs *pfsense.FirewallFilterRules) diag.Diagnostics {
	var diags diag.Diagnostics

	rs.Group = m.Interface.ValueString()

	var rules []FirewallFilterRuleModel
	if !m.Rules.IsNull() && !m.Rules.IsUnknown() {
		diags.Append(m.Rules.ElementsAs(ctx, &rules, false)...)
	}

	rs.Rules = make([]pfsense.FirewallFilterRule, 0, len(rules))
	for _, rule := range rules {
		rs.Rules = append(rs.Rules, rule.Value())
	}

	return diags
}

func NewFirewallFilterRulesResource() resource.Resource { //nolint:ireturn
	return &FirewallFilterRulesResource{}
}

type FirewallFilterRulesResource struct {
	client *pfsense.Client
}

func (r *FirewallFilterRulesResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_filter_rules", req.ProviderTypeName)
}

func ruleString(description string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{
		Description: description,
		Optional:    true,
		Validators:  append([]validator.String{stringvalidator.LengthAtLeast(1)}, validators...),
	}
}

func ruleBool(description string) schema.BoolAttribute {
	return schema.BoolAttribute{Description: description, Optional: true, Computed: true, Default: booldefault.StaticBool(false)}
}

func ruleStringDefault(description string, value string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{
		Description: description,
		Optional:    true,
		Computed:    true,
		Default:     stringdefault.StaticString(value),
		Validators:  append([]validator.String{stringvalidator.LengthAtLeast(1)}, validators...),
	}
}

func (r *FirewallFilterRulesResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "The ordered firewall rules of one interface, interface group or the floating tab. Rules are " +
			"evaluated top to bottom, so list order matters. Rules pfSense created for a port forward (associated " +
			"filter rules) are not listed and keep their place. Destroying this resource only removes it from " +
			"Terraform; pfSense keeps the rules.",
		MarkdownDescription: "The ordered [firewall rules](https://docs.netgate.com/pfsense/en/latest/firewall/index.html) " +
			"of one interface, interface group or the floating tab. Rules are evaluated top to bottom, so list order " +
			"matters. Rules pfSense created for a port forward (associated filter rules) are not listed and keep their " +
			"place. Destroying this resource only removes it from Terraform; pfSense keeps the rules." +
			privilegesMarkdown(pfsense.FirewallFilterRules{}),
		Attributes: map[string]schema.Attribute{
			"interface": schema.StringAttribute{
				Description: "Interface ('wan', 'lan', 'opt1'), interface group ('WireGuard'), 'enc0' (IPsec), " +
					"'openvpn', or 'floating' for the floating tab.",
				Required:      true,
				Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"rules": schema.ListNestedAttribute{
				Description: "Rules in evaluation order.",
				Optional:    true,
				Computed:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.ObjectType{AttrTypes: FirewallFilterRuleModel{}.AttrTypes()}, []attr.Value{})),
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"type": ruleStringDefault("Action: 'pass' (default), 'block', 'reject' or 'match' (floating only).", "pass",
							stringvalidator.OneOf(pfsense.FirewallFilterRuleTypes...)),
						"interfaces": ruleString("Floating rules only: interfaces the rule applies to, comma separated ('wan' or 'wan,opt3')."),
						"ip_protocol": ruleString("Address family: 'inet', 'inet6' or 'inet46'. Unset means IPv4 (pfSense's default).",
							stringvalidator.OneOf(pfsense.FirewallFilterIPProtocols...)),
						"protocol":         ruleString("Protocol, such as 'tcp', 'udp', 'tcp/udp' or 'icmp'. Unset for any."),
						"icmp_type":        ruleString("ICMP subtypes, comma separated, for protocol 'icmp'."),
						"source":           ruleStringDefault("Source: 'any' (default), a pfSense network name ('lan', 'lanip', '(self)'), an alias, an IP or a CIDR.", pfsense.NATPortForwardAddressAny),
						"source_not":       ruleBool("Invert the source match."),
						"source_port":      ruleString("Source port, range ('1000-2000') or port alias."),
						"destination":      ruleStringDefault("Destination: 'any' (default), a pfSense network name, an alias, an IP or a CIDR.", pfsense.NATPortForwardAddressAny),
						"destination_not":  ruleBool("Invert the destination match."),
						"destination_port": ruleString("Destination port, range or port alias."),
						"gateway":          ruleString("Gateway or gateway group for policy routing, such as 'WAN_DHCP'."),
						"description":      ruleString(descriptionDescription),
						"disabled":         ruleBool("Disable the rule."),
						"log":              ruleBool("Log packets matched by the rule."),
						"tag":              ruleString("Tag set on matching packets."),
						"tagged":           ruleString("Match packets carrying this tag."),
						"state_type": ruleString("State type: 'keep state', 'sloppy state', 'synproxy state' or 'none'.",
							stringvalidator.OneOf(pfsense.FirewallFilterStateTypes...)),
						"schedule": ruleString("Schedule name."),
						"direction": ruleString("Direction: 'any', 'in' or 'out'. Mostly used on floating rules.",
							stringvalidator.OneOf(pfsense.FirewallFilterDirections...)),
						"quick": ruleBool("Apply the action on match and stop evaluating. Used on floating rules (interface rules always stop)."),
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

func (r *FirewallFilterRulesResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *FirewallFilterRulesResource) write(ctx context.Context, data *FirewallFilterRulesResourceModel, diags *diag.Diagnostics) {
	var req pfsense.FirewallFilterRules
	diags.Append(data.Value(ctx, &req)...)

	if diags.HasError() {
		return
	}

	out, err := r.client.SetFirewallFilterRules(ctx, req)
	if addError(diags, "Error saving firewall rules", err) {
		return
	}

	diags.Append(data.Set(ctx, *out)...)
}

func (r *FirewallFilterRulesResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data FirewallFilterRulesResourceModel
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
		addWarning(&resp.Diagnostics, "Error applying firewall rules", r.client.ApplyFirewallFilterChanges(ctx))
	}
}

func (r *FirewallFilterRulesResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data FirewallFilterRulesResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	out, err := r.client.GetFirewallFilterRules(ctx, data.Interface.ValueString())
	if addError(&resp.Diagnostics, "Error reading firewall rules", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *out)...)

	if data.Apply.IsNull() {
		data.Apply = types.BoolValue(defaultApply)
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *FirewallFilterRulesResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data, state FirewallFilterRulesResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Only the apply flag changed (typical right after an import): nothing to send to pfSense.
	if data.Rules.Equal(state.Rules) {
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

		return
	}

	r.write(ctx, &data, &resp.Diagnostics)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		addWarning(&resp.Diagnostics, "Error applying firewall rules", r.client.ApplyFirewallFilterChanges(ctx))
	}
}

// Delete forgets the resource without touching pfSense: deleting an interface's rules because a Terraform resource
// went away could lock you out.
func (r *FirewallFilterRulesResource) Delete(ctx context.Context, _ resource.DeleteRequest, resp *resource.DeleteResponse) {
	resp.State.RemoveResource(ctx)
}

// ImportState takes the interface (or "floating") as the id.
func (r *FirewallFilterRulesResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), types.StringValue(req.ID))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}
