package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ resource.Resource                = (*DNSForwarderHostOverrideResource)(nil)
	_ resource.ResourceWithConfigure   = (*DNSForwarderHostOverrideResource)(nil)
	_ resource.ResourceWithImportState = (*DNSForwarderHostOverrideResource)(nil)
)

type DNSForwarderHostOverrideResourceModel struct {
	DNSForwarderHostOverrideModel

	Apply types.Bool `tfsdk:"apply"`
}

func NewDNSForwarderHostOverrideResource() resource.Resource { //nolint:ireturn
	return &DNSForwarderHostOverrideResource{}
}

type DNSForwarderHostOverrideResource struct {
	client *pfsense.Client
}

func (r *DNSForwarderHostOverrideResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_dnsforwarder_hostoverride", req.ProviderTypeName)
}

func (r *DNSForwarderHostOverrideResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "DNS forwarder host override. Host for which the forwarder's standard DNS lookup process should be overridden and a specific IPv4 or IPv6 address should automatically be returned by the forwarder.",
		MarkdownDescription: "DNS forwarder [host override](https://docs.netgate.com/pfsense/en/latest/services/dns/forwarder-host-overrides.html). Host for which the forwarder's standard DNS lookup process should be overridden and a specific IPv4 or IPv6 address should automatically be returned by the forwarder." + privilegesMarkdown(pfsense.DNSForwarderHostOverride{}),
		Attributes: map[string]schema.Attribute{
			"host": schema.StringAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["host"].Description,
				Optional:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringIsDNSLabel(),
				},
			},
			"domain": schema.StringAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["domain"].Description,
				Required:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
				Validators: []validator.String{
					stringIsDomain(),
				},
			},
			"ip_address": schema.StringAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["ip_address"].Description,
				Required:    true,
				Validators: []validator.String{
					stringIsIPAddress("Any"),
				},
			},
			"description": schema.StringAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["description"].Description,
				Optional:    true,
				Validators: []validator.String{
					stringvalidator.LengthAtLeast(1),
				},
			},
			"apply": schema.BoolAttribute{
				Description:         applyDescription,
				MarkdownDescription: applyMarkdownDescription,
				Computed:            true,
				Optional:            true,
				Default:             booldefault.StaticBool(defaultApply),
			},
			"fqdn": schema.StringAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["fqdn"].Description,
				Computed:    true,
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"aliases": schema.ListNestedAttribute{
				Description: DNSForwarderHostOverrideModel{}.descriptions()["aliases"].Description,
				Computed:    true,
				Optional:    true,
				Default:     listdefault.StaticValue(types.ListValueMust(types.ObjectType{AttrTypes: DNSForwarderHostOverrideAliasModel{}.AttrTypes()}, []attr.Value{})),
				NestedObject: schema.NestedAttributeObject{
					Attributes: map[string]schema.Attribute{
						"host": schema.StringAttribute{
							Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["host"].Description,
							Optional:    true,
							Validators: []validator.String{
								stringIsDNSLabel(),
							},
						},
						"domain": schema.StringAttribute{
							Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["domain"].Description,
							Required:    true,
							Validators: []validator.String{
								stringIsDomain(),
							},
						},
						"description": schema.StringAttribute{
							Description: DNSForwarderHostOverrideAliasModel{}.descriptions()["description"].Description,
							Optional:    true,
							Validators: []validator.String{
								stringvalidator.LengthAtLeast(1),
							},
						},
					},
				},
			},
		},
	}
}

func (r *DNSForwarderHostOverrideResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	client, ok := configureResourceClient(req, resp)
	if !ok {
		return
	}

	r.client = client
}

func (r *DNSForwarderHostOverrideResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *DNSForwarderHostOverrideResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var hostOverrideReq pfsense.DNSForwarderHostOverride
	resp.Diagnostics.Append(data.Value(ctx, &hostOverrideReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	hostOverride, err := r.client.CreateDNSForwarderHostOverride(ctx, hostOverrideReq)
	if addError(&resp.Diagnostics, "Error creating host override", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *hostOverride)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err = r.client.ApplyDNSForwarderChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying host override", err)
	}
}

func (r *DNSForwarderHostOverrideResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *DNSForwarderHostOverrideResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	hostOverride, err := r.client.GetDNSForwarderHostOverride(ctx, data.FQDN.ValueString())

	if errors.Is(err, pfsense.ErrNotFound) {
		resp.State.RemoveResource(ctx)

		return
	}

	if addError(&resp.Diagnostics, "Error reading host override", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *hostOverride)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *DNSForwarderHostOverrideResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *DNSForwarderHostOverrideResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	var state *DNSForwarderHostOverrideResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)

	if resp.Diagnostics.HasError() {
		return
	}

	// Only the apply flag changed (typical right after an import, which records the default): nothing to send to
	// pfSense, so keep the stored values and skip both the save and the apply.
	if data.DNSForwarderHostOverrideModel.equalSettings(state.DNSForwarderHostOverrideModel) {
		data.FQDN = state.FQDN
		resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

		return
	}

	var hostOverrideReq pfsense.DNSForwarderHostOverride
	resp.Diagnostics.Append(data.Value(ctx, &hostOverrideReq)...)

	if resp.Diagnostics.HasError() {
		return
	}

	hostOverride, err := r.client.UpdateDNSForwarderHostOverride(ctx, hostOverrideReq)
	if addError(&resp.Diagnostics, "Error updating host override", err) {
		return
	}

	resp.Diagnostics.Append(data.Set(ctx, *hostOverride)...)

	if resp.Diagnostics.HasError() {
		return
	}

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)

	if data.Apply.ValueBool() {
		err = r.client.ApplyDNSForwarderChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying host override", err)
	}
}

func (r *DNSForwarderHostOverrideResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var data *DNSForwarderHostOverrideResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)

	if resp.Diagnostics.HasError() {
		return
	}

	err := r.client.DeleteDNSForwarderHostOverride(ctx, data.FQDN.ValueString())
	if addError(&resp.Diagnostics, "Error deleting host override", err) {
		return
	}

	resp.State.RemoveResource(ctx)

	if data.Apply.ValueBool() {
		err = r.client.ApplyDNSForwarderChanges(ctx)
		addWarning(&resp.Diagnostics, "Error applying host override", err)
	}
}

func (r *DNSForwarderHostOverrideResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	idParts := strings.Split(req.ID, ",")

	if len(idParts) != 2 || idParts[1] == "" {
		resp.Diagnostics.AddError(
			"Unexpected Import Identifier",
			fmt.Sprintf("Expected import identifier with format: host,domain. Got: %q", req.ID),
		)

		return
	}

	var hostOverride pfsense.DNSForwarderHostOverride

	if idParts[0] != "" {
		if addError(&resp.Diagnostics, "Host cannot be parsed", hostOverride.SetHost(idParts[0])) {
			return
		}
		resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("host"), types.StringValue(hostOverride.Host))...)
	}

	if addError(&resp.Diagnostics, "Domain cannot be parsed", hostOverride.SetDomain(idParts[1])) {
		return
	}

	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("domain"), types.StringValue(hostOverride.Domain))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("fqdn"), types.StringValue(hostOverride.FQDN()))...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("apply"), types.BoolValue(defaultApply))...)
}
