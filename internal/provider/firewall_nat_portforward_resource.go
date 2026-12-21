package provider

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                   = (*FirewallNATPortForwardResource)(nil)
	_ resource.ResourceWithConfigure      = (*FirewallNATPortForwardResource)(nil)
	_ resource.ResourceWithImportState    = (*FirewallNATPortForwardResource)(nil)
	_ resource.ResourceWithValidateConfig = (*FirewallNATPortForwardResource)(nil)
)

type FirewallNATPortForwardResourceModel struct {
	FirewallNATPortForwardModel

	Apply types.Bool `tfsdk:"apply"`
}

func NewFirewallNATPortForwardResource() resource.Resource { //nolint:ireturn
	return &FirewallNATPortForwardResource{}
}

type FirewallNATPortForwardResource struct {
	client *pfsense.Client
}

func (r *FirewallNATPortForwardResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_nat_port_forward", req.ProviderTypeName)
}

func natStringAttr(name string, required bool, replace bool, validators ...validator.String) schema.StringAttribute {
	desc := FirewallNATPortForwardModel{}.descriptions()[name]
	attribute := schema.StringAttribute{
		Description:         desc.Description,
		MarkdownDescription: desc.MarkdownDescription,
		Required:            required,
		Optional:            !required,
		Validators:          validators,
	}

	if replace {
		attribute.PlanModifiers = []planmodifier.String{stringplanmodifier.RequiresReplace()}
	}

	return attribute
}

func natStringDefaultAttr(name string, value string, replace bool, validators ...validator.String) schema.StringAttribute {
	attribute := natStringAttr(name, false, replace, validators...)
	attribute.Computed = true
	attribute.Default = stringdefault.StaticString(value)

	return attribute
}

func natBoolAttr(name string) schema.BoolAttribute {
	desc := FirewallNATPortForwardModel{}.descriptions()[name]

	return schema.BoolAttribute{
		Description:         desc.Description,
		MarkdownDescription: desc.MarkdownDescription,
		Optional:            true,
		Computed:            true,
		Default:             booldefault.StaticBool(false),
	}
}

func (r *FirewallNATPortForwardResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	nonEmpty := stringvalidator.LengthAtLeast(1)

	resp.Schema = schema.Schema{
		Description: "Firewall NAT port forward. Redirects traffic arriving on an interface to an internal target. " +
			"A rule is identified by interface, ip_protocol, protocol, destination_address and destination_port; " +
			"changing any of them replaces the rule.",
		MarkdownDescription: "Firewall NAT [port forward](https://docs.netgate.com/pfsense/en/latest/nat/port-forwards.html). " +
			"Redirects traffic arriving on an interface to an internal target. A rule is identified by `interface`, " +
			"`ip_protocol`, `protocol`, `destination_address` and `destination_port`; changing any of them replaces the rule." +
			privilegesMarkdown(pfsense.NATPortForward{}),
		Attributes: map[string]schema.Attribute{
			"interface": natStringAttr("interface", true, true, nonEmpty),
			"ip_protocol": natStringDefaultAttr("ip_protocol", pfsense.NATPortForwardIPProtocolIPv4, true,
				stringvalidator.OneOf(pfsense.NATPortForwardIPProtocols...)),
			"protocol": natStringAttr("protocol", true, true,
				stringvalidator.OneOf(pfsense.NATPortForwardProtocols...)),
			"source_address":      natStringDefaultAttr("source_address", pfsense.NATPortForwardAddressAny, false, nonEmpty),
			"source_not":          natBoolAttr("source_not"),
			"source_port":         natStringAttr("source_port", false, false, nonEmpty),
			"destination_address": natStringAttr("destination_address", true, true, nonEmpty),
			"destination_not":     natBoolAttr("destination_not"),
			"destination_port":    natStringAttr("destination_port", false, true, nonEmpty),
			"target":              natStringAttr("target", false, false, nonEmpty),
			"target_port":         natStringAttr("target_port", false, false, nonEmpty),
			"description":         natStringAttr("description", false, false, nonEmpty),
			"disabled":            natBoolAttr("disabled"),
			"no_rdr":              natBoolAttr("no_rdr"),
			"nat_reflection": natStringDefaultAttr("nat_reflection", pfsense.NATReflectionDefault, false,
				stringvalidator.OneOf(pfsense.NATReflectionModes...)),
			"filter_rule_association": natStringDefaultAttr("filter_rule_association", pfsense.NATFilterRuleAssociated, false,
				stringvalidator.OneOf(pfsense.NATFilterRuleAssociations...)),
			"associated_rule_id": schema.StringAttribute{
				Description: FirewallNATPortForwardModel{}.descriptions()["associated_rule_id"].Description,
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					natAssociatedRuleIDModifier{},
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

func (r *FirewallNATPortForwardResource) ValidateConfig(ctx context.Context, req resource.ValidateConfigRequest, resp *resource.ValidateConfigResponse) {
	var data FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() || data.Protocol.IsUnknown() || data.NoRDR.IsUnknown() {
		return
	}

	ports := pfsense.NATProtocolTakesPorts(data.Protocol.ValueString())
	noRDR := data.NoRDR.ValueBool()

	if ports && data.DestinationPort.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("destination_port"), "Missing destination port",
			"destination_port is required for port protocols; use \"1-65535\" for any port.")
	}

	if !ports {
		for _, attr := range []struct {
			name  string
			value types.String
		}{{"source_port", data.SourcePort}, {"destination_port", data.DestinationPort}, {"target_port", data.TargetPort}} {
			if !attr.value.IsNull() {
				resp.Diagnostics.AddAttributeError(path.Root(attr.name), "Port not allowed",
					fmt.Sprintf("%s can only be set for port protocols (%v).", attr.name, pfsense.NATPortForwardPortProtocols))
			}
		}
	}

	if !noRDR && data.Target.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("target"), "Missing target", "target is required unless no_rdr is true.")
	}

	if !noRDR && ports && data.TargetPort.IsNull() {
		resp.Diagnostics.AddAttributeError(path.Root("target_port"), "Missing target port",
			"target_port is required for port protocols unless no_rdr is true.")
	}
}

func (r *FirewallNATPortForwardResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *FirewallNATPortForwardResource) apply(ctx context.Context, data *FirewallNATPortForwardResourceModel, diags *diag.Diagnostics) {
	if data.Apply.ValueBool() {
		addWarning(diags, "Error applying port forward", r.client.ApplyNATChanges(ctx))
	}
}

func (r *FirewallNATPortForwardResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var ruleReq pfsense.NATPortForward
	resp.Diagnostics.Append(data.Value(ctx, &ruleReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.client.CreateNATPortForward(ctx, ruleReq)
	if addError(&resp.Diagnostics, "Error creating port forward", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *rule)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	r.apply(ctx, data, &resp.Diagnostics)
}

func (r *FirewallNATPortForwardResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.client.GetNATPortForward(ctx, data.key())

	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error reading port forward", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *rule)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *FirewallNATPortForwardResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var state *FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Only the apply flag changed (typical right after an import): nothing to send to pfSense.
	if data.FirewallNATPortForwardModel.equalSettings(state.FirewallNATPortForwardModel) {
		data.AssociatedRuleID = state.AssociatedRuleID
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

		return
	}

	var ruleReq pfsense.NATPortForward
	resp.Diagnostics.Append(data.Value(ctx, &ruleReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	rule, err := r.client.UpdateNATPortForward(ctx, ruleReq)
	if addError(&resp.Diagnostics, "Error updating port forward", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *rule)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
	r.apply(ctx, data, &resp.Diagnostics)
}

func (r *FirewallNATPortForwardResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *FirewallNATPortForwardResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DeleteNATPortForward(ctx, data.key())
	if addError(&resp.Diagnostics, "Error deleting port forward", err) {
		return
	}

	resp.State.RemoveResource(ctx)
	r.apply(ctx, data, &resp.Diagnostics)
}

func (r *FirewallNATPortForwardResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	key, err := pfsense.ParseNATPortForwardKey(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Unexpected Import Identifier", err.Error())

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), types.StringValue(key.Interface))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("ip_protocol"), types.StringValue(key.IPProtocol))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("protocol"), types.StringValue(key.Protocol))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("destination_address"), types.StringValue(key.DestinationAddress))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("destination_port"), stringOrNull(key.DestinationPort))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}

// natAssociatedRuleIDModifier keeps the associated filter rule id from state unless filter_rule_association changes,
// so an update that does not touch the association does not show the id as "known after apply".
type natAssociatedRuleIDModifier struct{}

func (natAssociatedRuleIDModifier) Description(_ context.Context) string {
	return "Keeps the prior associated rule id unless filter_rule_association changes."
}

func (m natAssociatedRuleIDModifier) MarkdownDescription(ctx context.Context) string {
	return m.Description(ctx)
}

func (natAssociatedRuleIDModifier) PlanModifyString(ctx context.Context, req planmodifier.StringRequest, resp *planmodifier.StringResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() || !req.PlanValue.IsUnknown() {
		return
	}

	var planned, prior types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("filter_rule_association"), &planned)...)
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("filter_rule_association"), &prior)...)

	if resp.Diagnostics.HasError() || planned.IsUnknown() || !planned.Equal(prior) {
		return
	}

	resp.PlanValue = req.StateValue
}
