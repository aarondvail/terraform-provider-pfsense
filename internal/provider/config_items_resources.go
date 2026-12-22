package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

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

// Shared schema helpers for the config item resources.

func ciKey(description string) schema.StringAttribute {
	return schema.StringAttribute{
		Description:   description,
		Required:      true,
		Validators:    []validator.String{stringvalidator.LengthAtLeast(1)},
		PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
	}
}

func ciReq(description string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{Description: description, Required: true,
		Validators: append([]validator.String{stringvalidator.LengthAtLeast(1)}, validators...)}
}

func ciOpt(description string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{Description: description, Optional: true,
		Validators: append([]validator.String{stringvalidator.LengthAtLeast(1)}, validators...)}
}

func ciDefault(description string, value string, validators ...validator.String) schema.StringAttribute {
	return schema.StringAttribute{Description: description, Optional: true, Computed: true,
		Default: stringdefault.StaticString(value), Validators: validators}
}

func ciBool(description string, value bool) schema.BoolAttribute {
	return schema.BoolAttribute{Description: description, Optional: true, Computed: true, Default: booldefault.StaticBool(value)}
}

func ciList(description string, required bool) schema.ListAttribute {
	a := schema.ListAttribute{Description: description, ElementType: types.StringType}
	if required {
		a.Required = true
	} else {
		a.Optional = true
		a.Computed = true
		a.Default = listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{}))
	}

	return a
}

func ciApply() schema.BoolAttribute {
	return schema.BoolAttribute{Description: applyDescription, MarkdownDescription: applyMarkdownDescription,
		Optional: true, Computed: true, Default: booldefault.StaticBool(defaultApply)}
}

func strList(ctx context.Context, l types.List, diags *diag.Diagnostics) []string {
	var out []string
	if !l.IsNull() && !l.IsUnknown() {
		diags.Append(l.ElementsAs(ctx, &out, false)...)
	}

	return out
}

func listOfStrings(values []string) types.List {
	elems := make([]attr.Value, 0, len(values))
	for _, v := range values {
		elems = append(elems, types.StringValue(v))
	}

	return types.ListValueMust(types.StringType, elems)
}

// ciCore runs the shared CRUD flow; each resource supplies how to read, write, delete and apply.
type ciCore[M any] struct {
	client  *pfsense.Client
	what    string
	read    func(ctx context.Context, c *pfsense.Client, m *M, d *diag.Diagnostics) error // fills m from pfSense
	write   func(ctx context.Context, c *pfsense.Client, m *M, d *diag.Diagnostics) error // saves m, refreshes it
	del     func(ctx context.Context, c *pfsense.Client, m *M) error                      // nil = forget only
	apply   func(ctx context.Context, c *pfsense.Client, m *M) error
	applyOn func(m *M) bool
}

func (c *ciCore[M]) configure(req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if ok {
		c.client = client
	}
}

func (c *ciCore[M]) doApply(ctx context.Context, m *M, d *diag.Diagnostics) {
	if c.apply != nil && c.applyOn(m) {
		addWarning(d, "Error applying "+c.what, c.apply(ctx, c.client, m))
	}
}

func (c *ciCore[M]) create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var m M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if addError(&resp.Diagnostics, "Error saving "+c.what, c.write(ctx, c.client, &m, &resp.Diagnostics)) {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	c.doApply(ctx, &m, &resp.Diagnostics)
}

func (c *ciCore[M]) readState(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var m M
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := c.read(ctx, c.client, &m, &resp.Diagnostics)
	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error reading "+c.what, err) {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

func (c *ciCore[M]) update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var m M
	resp.Diagnostics.Append(req.Plan.Get(ctx, &m)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if addError(&resp.Diagnostics, "Error saving "+c.what, c.write(ctx, c.client, &m, &resp.Diagnostics)) {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
	c.doApply(ctx, &m, &resp.Diagnostics)
}

func (c *ciCore[M]) delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var m M
	resp.Diagnostics.Append(req.State.Get(ctx, &m)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if c.del != nil {
		if addError(&resp.Diagnostics, "Error deleting "+c.what, c.del(ctx, c.client, &m)) {
			return
		}

		c.doApply(ctx, &m, &resp.Diagnostics)
	}

	resp.State.RemoveResource(ctx)
}

// ================================================================ schedule

type ScheduleModel struct {
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Ranges      types.List   `tfsdk:"ranges"`
	Apply       types.Bool   `tfsdk:"apply"`
}

type ScheduleRangeModel struct {
	DaysOfWeek  types.String `tfsdk:"days_of_week"`
	Months      types.String `tfsdk:"months"`
	Days        types.String `tfsdk:"days"`
	StartTime   types.String `tfsdk:"start_time"`
	StopTime    types.String `tfsdk:"stop_time"`
	Description types.String `tfsdk:"description"`
}

func (ScheduleRangeModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{"days_of_week": types.StringType, "months": types.StringType, "days": types.StringType,
		"start_time": types.StringType, "stop_time": types.StringType, "description": types.StringType}
}

func (m *ScheduleModel) set(ctx context.Context, s pfsense.Schedule, d *diag.Diagnostics) {
	m.Name = types.StringValue(s.Name)
	m.Description = stringOrNull(s.Description)

	ranges := make([]ScheduleRangeModel, 0, len(s.Ranges))
	for _, r := range s.Ranges {
		ranges = append(ranges, ScheduleRangeModel{DaysOfWeek: stringOrNull(r.DaysOfWeek), Months: stringOrNull(r.Months),
			Days: stringOrNull(r.Days), StartTime: types.StringValue(r.StartTime), StopTime: types.StringValue(r.StopTime),
			Description: stringOrNull(r.Description)})
	}

	v, diags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: ScheduleRangeModel{}.AttrTypes()}, ranges)
	d.Append(diags...)
	m.Ranges = v
}

func (m ScheduleModel) value(ctx context.Context, d *diag.Diagnostics) pfsense.Schedule {
	s := pfsense.Schedule{Name: m.Name.ValueString(), Description: m.Description.ValueString()}

	var ranges []ScheduleRangeModel
	d.Append(m.Ranges.ElementsAs(ctx, &ranges, false)...)

	for _, r := range ranges {
		s.Ranges = append(s.Ranges, pfsense.ScheduleRange{DaysOfWeek: r.DaysOfWeek.ValueString(), Months: r.Months.ValueString(),
			Days: r.Days.ValueString(), StartTime: r.StartTime.ValueString(), StopTime: r.StopTime.ValueString(),
			Description: r.Description.ValueString()})
	}

	return s
}

type ScheduleResource struct{ ciCore[ScheduleModel] }

var _ resource.ResourceWithImportState = (*ScheduleResource)(nil)

func NewScheduleResource() resource.Resource { //nolint:ireturn
	return &ScheduleResource{ciCore[ScheduleModel]{
		what: "schedule",
		read: func(ctx context.Context, c *pfsense.Client, m *ScheduleModel, d *diag.Diagnostics) error {
			s, err := c.GetSchedule(ctx, m.Name.ValueString())
			if err == nil {
				m.set(ctx, *s, d)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *ScheduleModel, d *diag.Diagnostics) error {
			s, err := c.SetSchedule(ctx, m.value(ctx, d))
			if err == nil {
				m.set(ctx, *s, d)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *ScheduleModel) error {
			return c.DeleteSchedule(ctx, m.Name.ValueString())
		},
		apply: func(ctx context.Context, c *pfsense.Client, _ *ScheduleModel) error {
			return c.ReloadFirewallFilter(ctx)
		},
		applyOn: func(m *ScheduleModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *ScheduleResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_schedule"
}

func (r *ScheduleResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Firewall schedule: named time ranges that firewall rules can use (rule attribute 'schedule'). " +
			"A schedule used by a rule can't be deleted.",
		MarkdownDescription: "Firewall [schedule](https://docs.netgate.com/pfsense/en/latest/firewall/time-based-rules.html): named " +
			"time ranges that firewall rules can use (rule attribute `schedule`). A schedule used by a rule can't be deleted." +
			privilegesMarkdown(pfsense.Schedule{}),
		Attributes: map[string]schema.Attribute{
			"name":        ciKey("Schedule name: letters, digits and _ (up to 31)."),
			"description": ciOpt(descriptionDescription),
			"ranges": schema.ListNestedAttribute{
				Description: "Time ranges. Each uses either days_of_week (weekly) or months + days (specific dates).",
				Required:    true,
				NestedObject: schema.NestedAttributeObject{Attributes: map[string]schema.Attribute{
					"days_of_week": ciOpt("Weekdays, comma separated, 1 = Monday ... 7 = Sunday, e.g. '1,2,3,4,5'."),
					"months":       ciOpt("Specific dates: months, comma separated, paired with days, e.g. '12,12'."),
					"days":         ciOpt("Specific dates: days of the month, paired with months, e.g. '24,25'."),
					"start_time":   ciReq("Start time, H:MM, e.g. '8:00'."),
					"stop_time":    ciReq("Stop time, H:MM, e.g. '17:00' (use '23:59' for end of day)."),
					"description":  ciOpt("Description of the range."),
				}},
			},
			"apply": ciApply(),
		},
	}
}

func (r *ScheduleResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *ScheduleResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *ScheduleResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *ScheduleResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *ScheduleResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *ScheduleResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ gateway

type GatewayModel struct {
	Name           types.String `tfsdk:"name"`
	Interface      types.String `tfsdk:"interface"`
	Gateway        types.String `tfsdk:"gateway"`
	IPProtocol     types.String `tfsdk:"ip_protocol"`
	Monitor        types.String `tfsdk:"monitor"`
	MonitorDisable types.Bool   `tfsdk:"monitor_disable"`
	ActionDisable  types.Bool   `tfsdk:"action_disable"`
	Description    types.String `tfsdk:"description"`
	Weight         types.String `tfsdk:"weight"`
	Disabled       types.Bool   `tfsdk:"disabled"`
	Apply          types.Bool   `tfsdk:"apply"`
}

func (m *GatewayModel) set(g pfsense.Gateway) {
	m.Name, m.Interface, m.Gateway = types.StringValue(g.Name), types.StringValue(g.Interface), types.StringValue(g.Gateway)
	m.IPProtocol, m.Monitor = types.StringValue(g.IPProtocol), stringOrNull(g.Monitor)
	m.MonitorDisable, m.ActionDisable = types.BoolValue(g.MonitorDisable), types.BoolValue(g.ActionDisable)
	m.Description, m.Weight, m.Disabled = stringOrNull(g.Description), stringOrNull(g.Weight), types.BoolValue(g.Disabled)
}

func (m GatewayModel) value() pfsense.Gateway {
	return pfsense.Gateway{Name: m.Name.ValueString(), Interface: m.Interface.ValueString(), Gateway: m.Gateway.ValueString(),
		IPProtocol: m.IPProtocol.ValueString(), Monitor: m.Monitor.ValueString(), MonitorDisable: m.MonitorDisable.ValueBool(),
		ActionDisable: m.ActionDisable.ValueBool(), Description: m.Description.ValueString(), Weight: m.Weight.ValueString(),
		Disabled: m.Disabled.ValueBool()}
}

type GatewayResource struct{ ciCore[GatewayModel] }

var _ resource.ResourceWithImportState = (*GatewayResource)(nil)

func NewGatewayResource() resource.Resource { //nolint:ireturn
	return &GatewayResource{ciCore[GatewayModel]{
		what: "gateway",
		read: func(ctx context.Context, c *pfsense.Client, m *GatewayModel, _ *diag.Diagnostics) error {
			g, err := c.GetGateway(ctx, m.Name.ValueString())
			if err == nil {
				m.set(*g)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *GatewayModel, _ *diag.Diagnostics) error {
			g, err := c.SetGateway(ctx, m.value())
			if err == nil {
				m.set(*g)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *GatewayModel) error {
			return c.DeleteGateway(ctx, m.Name.ValueString())
		},
		apply:   func(ctx context.Context, c *pfsense.Client, _ *GatewayModel) error { return c.ApplyGatewayChanges(ctx) },
		applyOn: func(m *GatewayModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *GatewayResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gateway"
}

func (r *GatewayResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Gateway (System > Routing > Gateways). Changing name renames it in place and moves every reference to it. Deleting one that a rule, route, interface or group uses is refused.",
		MarkdownDescription: "[Gateway](https://docs.netgate.com/pfsense/en/latest/routing/gateway-configure.html) " +
			"(System > Routing > Gateways). Changing `name` renames it in place and moves every reference to it. Deleting one that a rule, route, interface or group uses is refused." +
			privilegesMarkdown(pfsense.Gateway{}),
		Attributes: map[string]schema.Attribute{
			"name": ciReq("Gateway name, e.g. 'WAN_DHCP'. Changing it renames the gateway in place and moves every rule, " +
				"route, gateway group member, default gateway and interface that uses it to the new name."),
			"interface":       ciReq("Interface the gateway is on ('wan', 'opt4' ...)."),
			"gateway":         ciReq("Gateway IP address, or 'dynamic' for DHCP/PPP/VPN interfaces."),
			"ip_protocol":     ciDefault("Address family: 'inet' (default) or 'inet6'.", "inet", stringvalidator.OneOf("inet", "inet6")),
			"monitor":         ciOpt("Alternative address to ping for monitoring. Unset to monitor the gateway itself."),
			"monitor_disable": ciBool("Disable gateway monitoring.", false),
			"action_disable":  ciBool("Disable gateway monitoring action (keep the gateway up when it looks down).", false),
			"description":     ciOpt(descriptionDescription),
			"weight":          ciOpt("Weight for gateway groups (1-30)."),
			"disabled":        ciBool("Disable the gateway.", false),
			"apply":           ciApply(),
		},
	}
}

func (r *GatewayResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *GatewayResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *GatewayResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *GatewayResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var state, plan GatewayModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)

	if resp.Diagnostics.HasError() {
		return
	}

	if from, to := state.Name.ValueString(), plan.Name.ValueString(); from != to {
		moved, err := r.client.RenameGateway(ctx, from, to)
		if addError(&resp.Diagnostics, "Error renaming gateway", err) {
			return
		}

		if len(moved) > 0 {
			resp.Diagnostics.AddWarning("Gateway renamed", fmt.Sprintf("%s is now %s; moved to the new name: %s. "+
				"Update any Terraform config that still says %s (rules, groups) or the next plan will set it back.",
				from, to, strings.Join(moved, ", "), from))
		}
	}

	r.update(ctx, req, resp)
}

func (r *GatewayResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *GatewayResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ interface

type InterfaceModel struct {
	Name         types.String `tfsdk:"name"`
	Device       types.String `tfsdk:"device"`
	Description  types.String `tfsdk:"description"`
	Enabled      types.Bool   `tfsdk:"enabled"`
	IPv4Type     types.String `tfsdk:"ipv4_type"`
	IPv4Address  types.String `tfsdk:"ipv4_address"`
	IPv4Prefix   types.String `tfsdk:"ipv4_prefix"`
	IPv4Gateway  types.String `tfsdk:"ipv4_gateway"`
	IPv6Type     types.String `tfsdk:"ipv6_type"`
	IPv6Address  types.String `tfsdk:"ipv6_address"`
	IPv6Prefix   types.String `tfsdk:"ipv6_prefix"`
	IPv6Gateway  types.String `tfsdk:"ipv6_gateway"`
	MTU          types.String `tfsdk:"mtu"`
	MSS          types.String `tfsdk:"mss"`
	SpoofMAC     types.String `tfsdk:"spoof_mac"`
	BlockPrivate types.Bool   `tfsdk:"block_private"`
	BlockBogons  types.Bool   `tfsdk:"block_bogons"`
	PDLength     types.String `tfsdk:"dhcp6_prefix_delegation_length"`
	PrefixOnly   types.Bool   `tfsdk:"dhcp6_prefix_only"`
	SendHint     types.Bool   `tfsdk:"dhcp6_send_prefix_hint"`
	UseIPv4      types.Bool   `tfsdk:"dhcp6_use_ipv4_parent"`
	WithoutRA    types.Bool   `tfsdk:"dhcp6_without_ra"`
	Track6If     types.String `tfsdk:"track6_interface"`
	Track6ID     types.String `tfsdk:"track6_prefix_id"`
	Apply        types.Bool   `tfsdk:"apply"`
}

func (m *InterfaceModel) set(i pfsense.Interface) {
	m.Name, m.Device, m.Description = types.StringValue(i.Name), types.StringValue(i.Device), stringOrNull(i.Description)
	m.Enabled = types.BoolValue(i.Enabled)
	m.IPv4Type, m.IPv4Address, m.IPv4Prefix, m.IPv4Gateway = types.StringValue(i.IPv4Type), stringOrNull(i.IPv4Address), stringOrNull(i.IPv4Prefix), stringOrNull(i.IPv4Gateway)
	m.IPv6Type, m.IPv6Address, m.IPv6Prefix, m.IPv6Gateway = types.StringValue(i.IPv6Type), stringOrNull(i.IPv6Address), stringOrNull(i.IPv6Prefix), stringOrNull(i.IPv6Gateway)
	m.MTU, m.MSS, m.SpoofMAC = stringOrNull(i.MTU), stringOrNull(i.MSS), stringOrNull(i.SpoofMAC)
	m.BlockPrivate, m.BlockBogons = types.BoolValue(i.BlockPrivate), types.BoolValue(i.BlockBogons)
	m.PDLength, m.PrefixOnly, m.SendHint = stringOrNull(i.DHCP6PDLength), types.BoolValue(i.DHCP6PrefixOnly), types.BoolValue(i.DHCP6SendHint)
	m.UseIPv4, m.WithoutRA = types.BoolValue(i.DHCP6UseIPv4), types.BoolValue(i.DHCP6WithoutRA)
	m.Track6If, m.Track6ID = stringOrNull(i.Track6Interface), stringOrNull(i.Track6PrefixID)
}

func (m InterfaceModel) value() pfsense.Interface {
	return pfsense.Interface{Name: m.Name.ValueString(), Device: m.Device.ValueString(), Description: m.Description.ValueString(),
		Enabled: m.Enabled.ValueBool(), IPv4Type: m.IPv4Type.ValueString(), IPv4Address: m.IPv4Address.ValueString(),
		IPv4Prefix: m.IPv4Prefix.ValueString(), IPv4Gateway: m.IPv4Gateway.ValueString(), IPv6Type: m.IPv6Type.ValueString(),
		IPv6Address: m.IPv6Address.ValueString(), IPv6Prefix: m.IPv6Prefix.ValueString(), IPv6Gateway: m.IPv6Gateway.ValueString(),
		MTU: m.MTU.ValueString(), MSS: m.MSS.ValueString(), SpoofMAC: m.SpoofMAC.ValueString(),
		BlockPrivate: m.BlockPrivate.ValueBool(), BlockBogons: m.BlockBogons.ValueBool(),
		DHCP6PDLength: m.PDLength.ValueString(), DHCP6PrefixOnly: m.PrefixOnly.ValueBool(), DHCP6SendHint: m.SendHint.ValueBool(),
		DHCP6UseIPv4: m.UseIPv4.ValueBool(), DHCP6WithoutRA: m.WithoutRA.ValueBool(),
		Track6Interface: m.Track6If.ValueString(), Track6PrefixID: m.Track6ID.ValueString()}
}

type InterfaceResource struct{ ciCore[InterfaceModel] }

var _ resource.ResourceWithImportState = (*InterfaceResource)(nil)

func NewInterfaceResource() resource.Resource { //nolint:ireturn
	return &InterfaceResource{ciCore[InterfaceModel]{
		what: "interface",
		read: func(ctx context.Context, c *pfsense.Client, m *InterfaceModel, _ *diag.Diagnostics) error {
			i, err := c.GetInterface(ctx, m.Name.ValueString())
			if err == nil {
				m.set(*i)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *InterfaceModel, _ *diag.Diagnostics) error {
			i, err := c.SetInterface(ctx, m.value())
			if err == nil {
				m.set(*i)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *InterfaceModel) error {
			return c.DeleteIfaceItem(ctx, "interface", m.Name.ValueString())
		},
		apply: func(ctx context.Context, c *pfsense.Client, _ *InterfaceModel) error {
			return c.ApplyInterfaceChanges(ctx)
		},
		applyOn: func(m *InterfaceModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *InterfaceResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface"
}

var ipTypesV4 = []string{"none", "static", "dhcp", "pppoe", "pptp", "l2tp", "ppp"}    //nolint:gochecknoglobals
var ipTypesV6 = []string{"none", "static", "dhcp6", "slaac", "6rd", "6to4", "track6"} //nolint:gochecknoglobals

func (r *InterfaceResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Assigned interface (wan, lan, optN) and its addressing. Changes are applied like the Interfaces page's " +
			"Apply button, which reconfigures the interface: a wrong address on the interface Terraform talks through " +
			"cuts Terraform off. Deleting unassigns the interface; it is refused while rules, NAT, gateways, bridges or DHCP use it. " +
			"Settings not modeled here (DHCP client and IPv6 tracking options) are kept as they are.",
		MarkdownDescription: "Assigned [interface](https://docs.netgate.com/pfsense/en/latest/interfaces/index.html) (`wan`, `lan`, " +
			"`optN`) and its addressing. Changes are applied like the Interfaces page's Apply button, which reconfigures the " +
			"interface: a wrong address on the interface Terraform talks through cuts Terraform off. Deleting unassigns the " +
			"interface; it is refused while rules, NAT, gateways, bridges or DHCP use it. Settings not modeled here (DHCP client " +
			"and IPv6 tracking options) are kept as they are." + privilegesMarkdown(pfsense.Interface{}),
		Attributes: map[string]schema.Attribute{
			"name":          ciKey("Interface name: 'wan', 'lan' or 'optN'. New ones must use an unused optN."),
			"device":        ciReq("Network device: 'igb0', a VLAN 'igb1.10', 'bridge1', 'lagg0', 'ovpnc1' ..."),
			"description":   ciOpt("Interface name shown in the GUI, e.g. 'LAN'."),
			"enabled":       ciBool("Enable the interface.", true),
			"ipv4_type":     ciDefault("IPv4 configuration: 'none' (default), 'static', 'dhcp', 'pppoe' ...", "none", stringvalidator.OneOf(ipTypesV4...)),
			"ipv4_address":  ciOpt("Static IPv4 address."),
			"ipv4_prefix":   ciOpt("Static IPv4 prefix length, e.g. '24'."),
			"ipv4_gateway":  ciOpt("Upstream IPv4 gateway name for a static WAN-type interface."),
			"ipv6_type":     ciDefault("IPv6 configuration: 'none' (default), 'static', 'dhcp6', 'slaac', 'track6' ...", "none", stringvalidator.OneOf(ipTypesV6...)),
			"ipv6_address":  ciOpt("Static IPv6 address."),
			"ipv6_prefix":   ciOpt("Static IPv6 prefix length, e.g. '64'."),
			"ipv6_gateway":  ciOpt("Upstream IPv6 gateway name."),
			"mtu":           ciOpt("MTU. Unset for the default."),
			"mss":           ciOpt("MSS clamping value."),
			"spoof_mac":     ciOpt("MAC address to use instead of the device's own."),
			"block_private": ciBool("Block traffic from private networks (RFC 1918) and loopback. Usually only on WAN.", false),
			"block_bogons":  ciBool("Block bogon networks. Usually only on WAN.", false),
			"dhcp6_prefix_delegation_length": ciOpt("ipv6_type dhcp6: prefix size to ask the ISP for, 'none' or 48-64 (e.g. '56').",
				stringvalidator.RegexMatches(regexp.MustCompile(`^(none|4[89]|5[0-9]|6[0-4])$`), "'none' or 48-64")),
			"dhcp6_prefix_only":      ciBool("ipv6_type dhcp6: only request a prefix, not an address for this interface.", false),
			"dhcp6_send_prefix_hint": ciBool("ipv6_type dhcp6: send the prefix size as a hint.", false),
			"dhcp6_use_ipv4_parent":  ciBool("ipv6_type dhcp6: request through the IPv4 link (PPPoE and similar).", false),
			"dhcp6_without_ra":       ciBool("ipv6_type dhcp6: don't wait for a router advertisement (some ISPs need this).", false),
			"track6_interface":       ciOpt("ipv6_type track6: interface whose delegated prefix this one uses, e.g. 'wan'."),
			"track6_prefix_id": ciOpt("ipv6_type track6: which /64 of the delegated prefix, in hex as the GUI shows it ('0', '1', 'a' ...). Each tracking interface needs its own.",
				stringvalidator.RegexMatches(regexp.MustCompile(`^[0-9a-f]{1,4}$`), "lower-case hex")),
			"apply": ciApply(),
		},
	}
}

func (r *InterfaceResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *InterfaceResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *InterfaceResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *InterfaceResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *InterfaceResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *InterfaceResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ VLAN, bridge, LAGG

type VLANModel struct {
	Device      types.String `tfsdk:"device"`
	Parent      types.String `tfsdk:"parent"`
	Tag         types.String `tfsdk:"tag"`
	PCP         types.String `tfsdk:"pcp"`
	Description types.String `tfsdk:"description"`
	Apply       types.Bool   `tfsdk:"apply"`
}

type VLANResource struct{ ciCore[VLANModel] }

var _ resource.ResourceWithImportState = (*VLANResource)(nil)

func (m *VLANModel) set(v pfsense.VLAN) {
	m.Device, m.Parent, m.Tag = types.StringValue(v.Device()), types.StringValue(v.Parent), types.StringValue(v.Tag)
	m.PCP, m.Description = stringOrNull(v.PCP), stringOrNull(v.Description)
}

func NewVLANResource() resource.Resource { //nolint:ireturn
	return &VLANResource{ciCore[VLANModel]{
		what: "vlan",
		read: func(ctx context.Context, c *pfsense.Client, m *VLANModel, _ *diag.Diagnostics) error {
			v, err := c.GetVLAN(ctx, m.Device.ValueString())
			if err == nil {
				m.set(*v)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *VLANModel, _ *diag.Diagnostics) error {
			v, err := c.SetVLAN(ctx, pfsense.VLAN{Parent: m.Parent.ValueString(), Tag: m.Tag.ValueString(), PCP: m.PCP.ValueString(),
				Description: m.Description.ValueString()}, m.Apply.ValueBool())
			if err == nil {
				m.set(*v)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *VLANModel) error {
			return c.DeleteIfaceItem(ctx, "vlan", m.Device.ValueString())
		},
		applyOn: func(*VLANModel) bool { return false },
	}}
}

func (r *VLANResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface_vlan"
}

func (r *VLANResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "VLAN (Interfaces > VLANs). The VLAN device is '<parent>.<tag>'; assign it with pfsense_interface. " +
			"Deleting is refused while an interface, VLAN or LAGG uses it.",
		MarkdownDescription: "[VLAN](https://docs.netgate.com/pfsense/en/latest/vlan/index.html) (Interfaces > VLANs). The VLAN " +
			"device is `<parent>.<tag>`; assign it with `pfsense_interface`. Deleting is refused while an interface uses it." +
			privilegesMarkdown(pfsense.VLAN{}),
		Attributes: map[string]schema.Attribute{
			"device": schema.StringAttribute{Description: "VLAN device name, '<parent>.<tag>' (e.g. 'igb1.10').", Computed: true,
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"parent":      ciKey("Parent device, e.g. 'igb1' or 'lagg0'."),
			"tag":         ciKey("VLAN tag, 1-4094."),
			"pcp":         ciOpt("802.1p priority (0-7)."),
			"description": ciOpt(descriptionDescription),
			"apply":       ciApply(),
		},
	}
}

func (r *VLANResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *VLANResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *VLANResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *VLANResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *VLANResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

// ImportState takes the VLAN device, e.g. igb1.10.
func (r *VLANResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	parent, tag, ok := cutLast(req.ID, ".")
	if !ok {
		resp.Diagnostics.AddError("Unexpected Import Identifier", fmt.Sprintf("expected <parent>.<tag>, got %q", req.ID))

		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("device"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("parent"), parent)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("tag"), tag)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

func cutLast(s, sep string) (string, string, bool) {
	for i := len(s) - len(sep); i >= 0; i-- {
		if s[i:i+len(sep)] == sep {
			return s[:i], s[i+len(sep):], true
		}
	}

	return s, "", false
}

type BridgeModel struct {
	Device      types.String `tfsdk:"device"`
	Members     types.List   `tfsdk:"members"`
	Description types.String `tfsdk:"description"`
	Apply       types.Bool   `tfsdk:"apply"`
}

type BridgeResource struct{ ciCore[BridgeModel] }

var _ resource.ResourceWithImportState = (*BridgeResource)(nil)

func NewBridgeResource() resource.Resource { //nolint:ireturn
	set := func(m *BridgeModel, b pfsense.Bridge) {
		m.Device, m.Members, m.Description = types.StringValue(b.Device), listOfStrings(b.Members), stringOrNull(b.Description)
	}

	return &BridgeResource{ciCore[BridgeModel]{
		what: "bridge",
		read: func(ctx context.Context, c *pfsense.Client, m *BridgeModel, _ *diag.Diagnostics) error {
			b, err := c.GetBridge(ctx, m.Device.ValueString())
			if err == nil {
				set(m, *b)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *BridgeModel, d *diag.Diagnostics) error {
			b, err := c.SetBridge(ctx, pfsense.Bridge{Device: m.Device.ValueString(), Members: strList(ctx, m.Members, d),
				Description: m.Description.ValueString()}, m.Apply.ValueBool())
			if err == nil {
				set(m, *b)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *BridgeModel) error {
			return c.DeleteIfaceItem(ctx, "bridge", m.Device.ValueString())
		},
		applyOn: func(*BridgeModel) bool { return false },
	}}
}

func (r *BridgeResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface_bridge"
}

func (r *BridgeResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Bridge (Interfaces > Bridges). Members are assigned interface names ('lan', 'opt20'). STP and other " +
			"advanced bridge settings are kept as they are. Deleting is refused while an interface uses the bridge.",
		MarkdownDescription: "[Bridge](https://docs.netgate.com/pfsense/en/latest/bridges/index.html) (Interfaces > Bridges). " +
			"Members are assigned interface names (`lan`, `opt20`). STP and other advanced bridge settings are kept as they are. " +
			"Deleting is refused while an interface uses the bridge." + privilegesMarkdown(pfsense.Bridge{}),
		Attributes: map[string]schema.Attribute{
			"device":      ciKey("Bridge device: 'bridge0', 'bridge1' ..."),
			"members":     ciList("Member interfaces, by assigned name ('lan', 'opt20').", true),
			"description": ciOpt(descriptionDescription),
			"apply":       ciApply(),
		},
	}
}

func (r *BridgeResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *BridgeResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *BridgeResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *BridgeResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *BridgeResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *BridgeResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("device"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

type LAGGModel struct {
	Device      types.String `tfsdk:"device"`
	Members     types.List   `tfsdk:"members"`
	Protocol    types.String `tfsdk:"protocol"`
	Description types.String `tfsdk:"description"`
	LACPTimeout types.String `tfsdk:"lacp_timeout"`
	Hash        types.String `tfsdk:"hash"`
	Apply       types.Bool   `tfsdk:"apply"`
}

type LAGGResource struct{ ciCore[LAGGModel] }

var _ resource.ResourceWithImportState = (*LAGGResource)(nil)

func NewLAGGResource() resource.Resource { //nolint:ireturn
	set := func(m *LAGGModel, l pfsense.LAGG) {
		m.Device, m.Members, m.Protocol = types.StringValue(l.Device), listOfStrings(l.Members), types.StringValue(l.Protocol)
		m.Description, m.LACPTimeout, m.Hash = stringOrNull(l.Description), stringOrNull(l.LACPTimeout), stringOrNull(l.Hash)
	}

	return &LAGGResource{ciCore[LAGGModel]{
		what: "lagg",
		read: func(ctx context.Context, c *pfsense.Client, m *LAGGModel, _ *diag.Diagnostics) error {
			l, err := c.GetLAGG(ctx, m.Device.ValueString())
			if err == nil {
				set(m, *l)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *LAGGModel, d *diag.Diagnostics) error {
			l, err := c.SetLAGG(ctx, pfsense.LAGG{Device: m.Device.ValueString(), Members: strList(ctx, m.Members, d),
				Protocol: m.Protocol.ValueString(), Description: m.Description.ValueString(), LACPTimeout: m.LACPTimeout.ValueString(),
				Hash: m.Hash.ValueString()}, m.Apply.ValueBool())
			if err == nil {
				set(m, *l)
			}

			return err
		},
		del: func(ctx context.Context, c *pfsense.Client, m *LAGGModel) error {
			return c.DeleteIfaceItem(ctx, "lagg", m.Device.ValueString())
		},
		applyOn: func(*LAGGModel) bool { return false },
	}}
}

func (r *LAGGResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_interface_lagg"
}

func (r *LAGGResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "LAGG (Interfaces > LAGGs): link aggregation of physical ports. Members are devices ('igb2'). " +
			"Deleting is refused while an interface or VLAN uses it.",
		MarkdownDescription: "[LAGG](https://docs.netgate.com/pfsense/en/latest/interfaces/lagg.html) (Interfaces > LAGGs): link " +
			"aggregation of physical ports. Members are devices (`igb2`). Deleting is refused while an interface or VLAN uses it." +
			privilegesMarkdown(pfsense.LAGG{}),
		Attributes: map[string]schema.Attribute{
			"device":       ciKey("LAGG device: 'lagg0', 'lagg1' ..."),
			"members":      ciList("Member devices ('igb2', 'igb3'). Members can't have an IP or be assigned elsewhere.", true),
			"protocol":     ciDefault("Protocol: 'lacp' (default), 'failover', 'loadbalance', 'roundrobin' or 'none'.", "lacp", stringvalidator.OneOf(pfsense.LAGGProtocols...)),
			"description":  ciOpt(descriptionDescription),
			"lacp_timeout": ciOpt("LACP timeout: 'slow' or 'fast'.", stringvalidator.OneOf("slow", "fast")),
			"hash":         ciOpt("Hash layers, e.g. 'l2,l3,l4'."),
			"apply":        ciApply(),
		},
	}
}

func (r *LAGGResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *LAGGResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *LAGGResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *LAGGResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *LAGGResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *LAGGResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("device"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}

// ================================================================ DHCPv4 server settings

type DHCPv4ServerModel struct {
	Interface        types.String `tfsdk:"interface"`
	Enabled          types.Bool   `tfsdk:"enabled"`
	RangeFrom        types.String `tfsdk:"range_from"`
	RangeTo          types.String `tfsdk:"range_to"`
	DNSServers       types.List   `tfsdk:"dns_servers"`
	WINSServers      types.List   `tfsdk:"wins_servers"`
	NTPServers       types.List   `tfsdk:"ntp_servers"`
	Gateway          types.String `tfsdk:"gateway"`
	Domain           types.String `tfsdk:"domain"`
	DomainSearchList types.String `tfsdk:"domain_search_list"`
	DefaultLeaseTime types.String `tfsdk:"default_lease_time"`
	MaxLeaseTime     types.String `tfsdk:"max_lease_time"`
	DenyUnknown      types.String `tfsdk:"deny_unknown"`
	StaticARP        types.Bool   `tfsdk:"static_arp"`
	Apply            types.Bool   `tfsdk:"apply"`
}

func (m *DHCPv4ServerModel) set(s pfsense.DHCPv4Server) {
	m.Interface, m.Enabled = types.StringValue(s.Interface), types.BoolValue(s.Enabled)
	m.RangeFrom, m.RangeTo = stringOrNull(s.RangeFrom), stringOrNull(s.RangeTo)
	m.DNSServers, m.WINSServers, m.NTPServers = listOfStrings(s.DNSServers), listOfStrings(s.WINSServers), listOfStrings(s.NTPServers)
	m.Gateway, m.Domain, m.DomainSearchList = stringOrNull(s.Gateway), stringOrNull(s.Domain), stringOrNull(s.DomainSearchList)
	m.DefaultLeaseTime, m.MaxLeaseTime = stringOrNull(s.DefaultLeaseTime), stringOrNull(s.MaxLeaseTime)
	m.DenyUnknown, m.StaticARP = stringOrNull(s.DenyUnknown), types.BoolValue(s.StaticARP)
}

type DHCPv4ServerResource struct{ ciCore[DHCPv4ServerModel] }

var _ resource.ResourceWithImportState = (*DHCPv4ServerResource)(nil)

func NewDHCPv4ServerResource() resource.Resource { //nolint:ireturn
	return &DHCPv4ServerResource{ciCore[DHCPv4ServerModel]{
		what: "dhcp server",
		read: func(ctx context.Context, c *pfsense.Client, m *DHCPv4ServerModel, _ *diag.Diagnostics) error {
			s, err := c.GetDHCPv4Server(ctx, m.Interface.ValueString())
			if err == nil {
				m.set(*s)
			}

			return err
		},
		write: func(ctx context.Context, c *pfsense.Client, m *DHCPv4ServerModel, d *diag.Diagnostics) error {
			s, err := c.SetDHCPv4Server(ctx, pfsense.DHCPv4Server{
				Interface: m.Interface.ValueString(), Enabled: m.Enabled.ValueBool(), RangeFrom: m.RangeFrom.ValueString(),
				RangeTo: m.RangeTo.ValueString(), DNSServers: strList(ctx, m.DNSServers, d), WINSServers: strList(ctx, m.WINSServers, d),
				NTPServers: strList(ctx, m.NTPServers, d), Gateway: m.Gateway.ValueString(), Domain: m.Domain.ValueString(),
				DomainSearchList: m.DomainSearchList.ValueString(), DefaultLeaseTime: m.DefaultLeaseTime.ValueString(),
				MaxLeaseTime: m.MaxLeaseTime.ValueString(), DenyUnknown: m.DenyUnknown.ValueString(), StaticARP: m.StaticARP.ValueBool()})
			if err == nil {
				m.set(*s)
			}

			return err
		},
		apply: func(ctx context.Context, c *pfsense.Client, m *DHCPv4ServerModel) error {
			return c.ApplyDHCPv4Changes(ctx, m.Interface.ValueString())
		},
		applyOn: func(m *DHCPv4ServerModel) bool { return m.Apply.ValueBool() },
	}}
}

func (r *DHCPv4ServerResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_dhcpv4_server"
}

func (r *DHCPv4ServerResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "DHCPv4 server settings of one interface (Services > DHCP Server). Static mappings are " +
			"pfsense_dhcpv4_staticmapping. Settings not modeled here (DDNS, PXE, custom options, pools) are kept as they are. " +
			"Destroying only removes it from Terraform.",
		MarkdownDescription: "DHCPv4 server settings of one interface (Services > DHCP Server). Static mappings are " +
			"`pfsense_dhcpv4_staticmapping`. Settings not modeled here (DDNS, PXE, custom options, pools) are kept as they are. " +
			"Destroying only removes it from Terraform." + privilegesMarkdown(pfsense.DHCPv4Server{}),
		Attributes: map[string]schema.Attribute{
			"interface":          ciKey("Interface: 'lan', 'opt1' ..."),
			"enabled":            ciBool("Enable the DHCP server on this interface.", true),
			"range_from":         ciOpt("First address of the pool."),
			"range_to":           ciOpt("Last address of the pool."),
			"dns_servers":        ciList("DNS servers handed out. Empty for pfSense's default (itself).", false),
			"wins_servers":       ciList("WINS servers handed out.", false),
			"ntp_servers":        ciList("NTP servers handed out.", false),
			"gateway":            ciOpt("Gateway handed out. Unset for the interface address."),
			"domain":             ciOpt("Domain name handed out. Unset for the system domain."),
			"domain_search_list": ciOpt("Domain search list, separated by ';'."),
			"default_lease_time": ciOpt("Default lease time in seconds."),
			"max_lease_time":     ciOpt("Maximum lease time in seconds."),
			"deny_unknown":       ciOpt("Deny unknown clients: 'enabled' (all interfaces' mappings) or 'class' (this interface's).", stringvalidator.OneOf("enabled", "class")),
			"static_arp":         ciBool("Static ARP entries for the static mappings.", false),
			"apply":              ciApply(),
		},
	}
}

func (r *DHCPv4ServerResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.configure(req, resp)
}

func (r *DHCPv4ServerResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.create(ctx, req, resp)
}

func (r *DHCPv4ServerResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	r.readState(ctx, req, resp)
}

func (r *DHCPv4ServerResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.update(ctx, req, resp)
}

func (r *DHCPv4ServerResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	r.delete(ctx, req, resp)
}

func (r *DHCPv4ServerResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("interface"), req.ID)...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), defaultApply)...)
}
