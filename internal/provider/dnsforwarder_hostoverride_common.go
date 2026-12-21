package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

type DNSForwarderHostOverridesModel struct {
	All types.List `tfsdk:"all"`
}

type DNSForwarderHostOverrideModel struct {
	Host        types.String `tfsdk:"host"`
	Domain      types.String `tfsdk:"domain"`
	IPAddress   types.String `tfsdk:"ip_address"`
	Description types.String `tfsdk:"description"`
	FQDN        types.String `tfsdk:"fqdn"`
	Aliases     types.List   `tfsdk:"aliases"`
}

type DNSForwarderHostOverrideAliasModel struct {
	Host        types.String `tfsdk:"host"`
	Domain      types.String `tfsdk:"domain"`
	Description types.String `tfsdk:"description"`
}

func (DNSForwarderHostOverrideModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"host": {
			Description: "Name of the host, without the domain part.",
		},
		"domain": {
			Description: "Parent domain of the host.",
		},
		"ip_address": {
			Description: "IPv4 or IPv6 address to be returned for the host. To return both, use two host overrides.",
		},
		"description": {
			Description: descriptionDescription,
		},
		"fqdn": {
			Description: "Fully qualified domain name of host.",
		},
		"aliases": {
			Description: "List of additional names for this host.",
		},
	}
}

func (DNSForwarderHostOverrideAliasModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"host": {
			Description: "Name of the host, without the domain part.",
		},
		"domain": {
			Description: "Parent domain of the host.",
		},
		"description": {
			Description: descriptionDescription,
		},
	}
}

func (DNSForwarderHostOverrideModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"host":        types.StringType,
		"domain":      types.StringType,
		"ip_address":  types.StringType,
		"description": types.StringType,
		"fqdn":        types.StringType,
		"aliases":     types.ListType{ElemType: types.ObjectType{AttrTypes: DNSForwarderHostOverrideAliasModel{}.AttrTypes()}},
	}
}

func (DNSForwarderHostOverrideAliasModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"host":        types.StringType,
		"domain":      types.StringType,
		"description": types.StringType,
	}
}

func (m *DNSForwarderHostOverridesModel) Set(ctx context.Context, hostOverrides pfsense.DNSForwarderHostOverrides) diag.Diagnostics {
	var diags diag.Diagnostics

	hostOverrideModels := make([]DNSForwarderHostOverrideModel, 0, len(hostOverrides))
	for _, hostOverride := range hostOverrides {
		var hostOverrideModel DNSForwarderHostOverrideModel
		diags.Append(hostOverrideModel.Set(ctx, hostOverride)...)
		hostOverrideModels = append(hostOverrideModels, hostOverrideModel)
	}

	hostOverridesValue, newDiags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: DNSForwarderHostOverrideModel{}.AttrTypes()}, hostOverrideModels)
	diags.Append(newDiags...)
	m.All = hostOverridesValue

	return diags
}

func (m *DNSForwarderHostOverrideModel) Set(ctx context.Context, hostOverride pfsense.DNSForwarderHostOverride) diag.Diagnostics {
	var diags diag.Diagnostics

	if hostOverride.Host != "" {
		m.Host = types.StringValue(hostOverride.Host)
	}

	m.Domain = types.StringValue(hostOverride.Domain)

	m.IPAddress = types.StringValue(hostOverride.StringifyIPAddress())

	if hostOverride.Description != "" {
		m.Description = types.StringValue(hostOverride.Description)
	}

	m.FQDN = types.StringValue(hostOverride.FQDN())

	hostOverrideAliasModels := make([]DNSForwarderHostOverrideAliasModel, 0, len(hostOverride.Aliases))
	for _, hostOverrideAlias := range hostOverride.Aliases {
		var hostOverrideAliasModel DNSForwarderHostOverrideAliasModel
		diags.Append(hostOverrideAliasModel.Set(ctx, hostOverrideAlias)...)
		hostOverrideAliasModels = append(hostOverrideAliasModels, hostOverrideAliasModel)
	}

	hostOverrideAliasesValue, newDiags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: DNSForwarderHostOverrideAliasModel{}.AttrTypes()}, hostOverrideAliasModels)
	diags.Append(newDiags...)
	m.Aliases = hostOverrideAliasesValue

	return diags
}

func (m *DNSForwarderHostOverrideAliasModel) Set(_ context.Context, hostOverrideAlias pfsense.HostOverrideAlias) diag.Diagnostics {
	var diags diag.Diagnostics

	if hostOverrideAlias.Host != "" {
		m.Host = types.StringValue(hostOverrideAlias.Host)
	}

	m.Domain = types.StringValue(hostOverrideAlias.Domain)

	if hostOverrideAlias.Description != "" {
		m.Description = types.StringValue(hostOverrideAlias.Description)
	}

	return diags
}

func (m DNSForwarderHostOverrideModel) Value(ctx context.Context, hostOverride *pfsense.DNSForwarderHostOverride) diag.Diagnostics {
	var diags diag.Diagnostics

	if !m.Host.IsNull() {
		addPathError(
			&diags,
			path.Root("host"),
			"Host cannot be parsed",
			hostOverride.SetHost(m.Host.ValueString()),
		)
	}

	addPathError(
		&diags,
		path.Root("domain"),
		"Domain cannot be parsed",
		hostOverride.SetDomain(m.Domain.ValueString()),
	)

	addPathError(
		&diags,
		path.Root("ip_address"),
		"IP address cannot be parsed",
		hostOverride.SetIPAddress(m.IPAddress.ValueString()),
	)

	if !m.Description.IsNull() {
		addPathError(
			&diags,
			path.Root("description"),
			"Description cannot be parsed",
			hostOverride.SetDescription(m.Description.ValueString()),
		)
	}

	var hostOverrideAliasModels []DNSForwarderHostOverrideAliasModel
	if !m.Aliases.IsNull() {
		diags.Append(m.Aliases.ElementsAs(ctx, &hostOverrideAliasModels, false)...)
	}

	hostOverride.Aliases = make([]pfsense.HostOverrideAlias, 0, len(hostOverrideAliasModels))
	for index, hostOverrideAliasModel := range hostOverrideAliasModels {
		var hostOverrideAlias pfsense.HostOverrideAlias

		diags.Append(hostOverrideAliasModel.Value(ctx, &hostOverrideAlias, path.Root("aliases").AtListIndex(index))...)
		hostOverride.Aliases = append(hostOverride.Aliases, hostOverrideAlias)
	}

	return diags
}

func (m DNSForwarderHostOverrideAliasModel) Value(_ context.Context, hostOverrideAlias *pfsense.HostOverrideAlias, attrPath path.Path) diag.Diagnostics {
	var diags diag.Diagnostics

	if !m.Host.IsNull() {
		addPathError(
			&diags,
			attrPath.AtName("host"),
			"Alias host cannot be parsed",
			hostOverrideAlias.SetHost(m.Host.ValueString()),
		)
	}

	addPathError(
		&diags,
		attrPath.AtName("domain"),
		"Alias domain cannot be parsed",
		hostOverrideAlias.SetDomain(m.Domain.ValueString()),
	)

	if !m.Description.IsNull() {
		addPathError(
			&diags,
			attrPath.AtName("description"),
			"Alias description cannot be parsed",
			hostOverrideAlias.SetDescription(m.Description.ValueString()),
		)
	}

	return diags
}

// equalSettings reports whether two models hold the same pfSense settings (everything except computed values).
func (m DNSForwarderHostOverrideModel) equalSettings(o DNSForwarderHostOverrideModel) bool {
	return m.Host.Equal(o.Host) &&
		m.Domain.Equal(o.Domain) &&
		m.IPAddress.Equal(o.IPAddress) &&
		m.Description.Equal(o.Description) &&
		m.Aliases.Equal(o.Aliases)
}
