package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

type FirewallNATPortForwardsModel struct {
	All types.List `tfsdk:"all"`
}

type FirewallNATPortForwardModel struct {
	Interface             types.String `tfsdk:"interface"`
	IPProtocol            types.String `tfsdk:"ip_protocol"`
	Protocol              types.String `tfsdk:"protocol"`
	SourceAddress         types.String `tfsdk:"source_address"`
	SourceNot             types.Bool   `tfsdk:"source_not"`
	SourcePort            types.String `tfsdk:"source_port"`
	DestinationAddress    types.String `tfsdk:"destination_address"`
	DestinationNot        types.Bool   `tfsdk:"destination_not"`
	DestinationPort       types.String `tfsdk:"destination_port"`
	Target                types.String `tfsdk:"target"`
	TargetPort            types.String `tfsdk:"target_port"`
	Description           types.String `tfsdk:"description"`
	Disabled              types.Bool   `tfsdk:"disabled"`
	NoRDR                 types.Bool   `tfsdk:"no_rdr"`
	NATReflection         types.String `tfsdk:"nat_reflection"`
	FilterRuleAssociation types.String `tfsdk:"filter_rule_association"`
	AssociatedRuleID      types.String `tfsdk:"associated_rule_id"`
}

func (FirewallNATPortForwardModel) descriptions() map[string]attrDescription {
	return map[string]attrDescription{
		"interface": {
			Description:         "Interface the rule matches on, by its pfSense name ('wan', 'lan', 'opt1', ...).",
			MarkdownDescription: "Interface the rule matches on, by its pfSense name (`wan`, `lan`, `opt1`, ...).",
		},
		"ip_protocol": {
			Description:         "Address family: 'inet' (IPv4), 'inet6' (IPv6) or 'inet46' (both). Defaults to 'inet'.",
			MarkdownDescription: "Address family: `inet` (IPv4), `inet6` (IPv6) or `inet46` (both). Defaults to `inet`.",
		},
		"protocol": {
			Description:         "Protocol, such as 'tcp', 'udp' or 'tcp/udp'.",
			MarkdownDescription: "Protocol, such as `tcp`, `udp` or `tcp/udp`.",
		},
		"source_address": {
			Description:         "Source: 'any', a pfSense network name ('lan', 'wanip', ...), an alias, an IP address or a CIDR. Defaults to 'any'.",
			MarkdownDescription: "Source: `any`, a pfSense network name (`lan`, `wanip`, ...), an alias, an IP address or a CIDR. Defaults to `any`.",
		},
		"source_not": {
			Description: "Invert the source match. Defaults to 'false'.",
		},
		"source_port": {
			Description:         "Source port, range ('1000-2000') or port alias. Leave unset for any.",
			MarkdownDescription: "Source port, range (`1000-2000`) or port alias. Leave unset for any.",
		},
		"destination_address": {
			Description:         "Destination: 'wanip' (the interface address), 'any', a pfSense network name, an alias, an IP address or a CIDR.",
			MarkdownDescription: "Destination: `wanip` (the interface address), `any`, a pfSense network name, an alias, an IP address or a CIDR.",
		},
		"destination_not": {
			Description: "Invert the destination match. Defaults to 'false'.",
		},
		"destination_port": {
			Description:         "Destination port, range ('1024-65535') or port alias. Required for port protocols, use '1-65535' for any.",
			MarkdownDescription: "Destination port, range (`1024-65535`) or port alias. Required for port protocols, use `1-65535` for any.",
		},
		"target": {
			Description: "Redirect target: an IP address, a host alias or a pfSense interface address name. Required unless no_rdr is set.",
		},
		"target_port": {
			Description: "Redirect target port: the first port of the range, or a port alias. Required for port protocols unless no_rdr is set.",
		},
		"description": {
			Description: descriptionDescription,
		},
		"disabled": {
			Description: "Disable the rule (and its associated filter rule). Defaults to 'false'.",
		},
		"no_rdr": {
			Description: "Do not redirect (exclude matching traffic from later port forwards). Defaults to 'false'.",
		},
		"nat_reflection": {
			Description:         "NAT reflection: 'default' (system setting), 'enable' (NAT + proxy), 'purenat' or 'disable'. Defaults to 'default'.",
			MarkdownDescription: "NAT reflection: `default` (system setting), `enable` (NAT + proxy), `purenat` or `disable`. Defaults to `default`.",
		},
		"filter_rule_association": {
			Description:         "Filter rule: 'associated' (pfSense keeps a matching pass rule in sync), 'pass' (pass without a filter rule) or 'none'. Defaults to 'associated'.",
			MarkdownDescription: "Filter rule: `associated` (pfSense keeps a matching pass rule in sync), `pass` (pass without a filter rule) or `none`. Defaults to `associated`.",
		},
		"associated_rule_id": {
			Description: "Id linking the port forward to its associated filter rule.",
		},
	}
}

func (FirewallNATPortForwardModel) AttrTypes() map[string]attr.Type {
	return map[string]attr.Type{
		"interface":               types.StringType,
		"ip_protocol":             types.StringType,
		"protocol":                types.StringType,
		"source_address":          types.StringType,
		"source_not":              types.BoolType,
		"source_port":             types.StringType,
		"destination_address":     types.StringType,
		"destination_not":         types.BoolType,
		"destination_port":        types.StringType,
		"target":                  types.StringType,
		"target_port":             types.StringType,
		"description":             types.StringType,
		"disabled":                types.BoolType,
		"no_rdr":                  types.BoolType,
		"nat_reflection":          types.StringType,
		"filter_rule_association": types.StringType,
		"associated_rule_id":      types.StringType,
	}
}

func stringOrNull(value string) types.String {
	if value == "" {
		return types.StringNull()
	}

	return types.StringValue(value)
}

func (m *FirewallNATPortForwardsModel) Set(ctx context.Context, rules pfsense.NATPortForwards) diag.Diagnostics {
	var diags diag.Diagnostics

	models := make([]FirewallNATPortForwardModel, 0, len(rules))
	for _, rule := range rules {
		var model FirewallNATPortForwardModel
		diags.Append(model.Set(ctx, rule)...)
		models = append(models, model)
	}

	value, newDiags := types.ListValueFrom(ctx, types.ObjectType{AttrTypes: FirewallNATPortForwardModel{}.AttrTypes()}, models)
	diags.Append(newDiags...)
	m.All = value

	return diags
}

func (m *FirewallNATPortForwardModel) Set(_ context.Context, rule pfsense.NATPortForward) diag.Diagnostics {
	var diags diag.Diagnostics

	m.Interface = types.StringValue(rule.Interface)
	m.IPProtocol = types.StringValue(rule.IPProtocol)
	m.Protocol = types.StringValue(rule.Protocol)
	m.SourceAddress = types.StringValue(rule.Source.Address)
	m.SourceNot = types.BoolValue(rule.Source.Not)
	m.SourcePort = stringOrNull(rule.Source.Port)
	m.DestinationAddress = types.StringValue(rule.Destination.Address)
	m.DestinationNot = types.BoolValue(rule.Destination.Not)
	m.DestinationPort = stringOrNull(rule.Destination.Port)
	m.Target = stringOrNull(rule.Target)
	m.TargetPort = stringOrNull(rule.TargetPort)
	m.Description = stringOrNull(rule.Description)
	m.Disabled = types.BoolValue(rule.Disabled)
	m.NoRDR = types.BoolValue(rule.NoRDR)
	m.NATReflection = types.StringValue(rule.NATReflection)
	m.FilterRuleAssociation = types.StringValue(rule.FilterRuleAssociation)
	m.AssociatedRuleID = stringOrNull(rule.AssociatedRuleID)

	return diags
}

func (m FirewallNATPortForwardModel) Value(_ context.Context, rule *pfsense.NATPortForward) diag.Diagnostics {
	var diags diag.Diagnostics

	rule.Interface = m.Interface.ValueString()
	rule.IPProtocol = m.IPProtocol.ValueString()
	rule.Protocol = m.Protocol.ValueString()
	rule.Source = pfsense.NATAddress{
		Address: m.SourceAddress.ValueString(),
		Not:     m.SourceNot.ValueBool(),
		Port:    m.SourcePort.ValueString(),
	}
	rule.Destination = pfsense.NATAddress{
		Address: m.DestinationAddress.ValueString(),
		Not:     m.DestinationNot.ValueBool(),
		Port:    m.DestinationPort.ValueString(),
	}
	rule.Target = m.Target.ValueString()
	rule.TargetPort = m.TargetPort.ValueString()
	rule.Description = m.Description.ValueString()
	rule.Disabled = m.Disabled.ValueBool()
	rule.NoRDR = m.NoRDR.ValueBool()
	rule.NATReflection = m.NATReflection.ValueString()
	rule.FilterRuleAssociation = m.FilterRuleAssociation.ValueString()

	return diags
}

func (m FirewallNATPortForwardModel) key() pfsense.NATPortForwardKey {
	return pfsense.NATPortForwardKey{
		Interface:          m.Interface.ValueString(),
		IPProtocol:         m.IPProtocol.ValueString(),
		Protocol:           m.Protocol.ValueString(),
		DestinationAddress: m.DestinationAddress.ValueString(),
		DestinationPort:    m.DestinationPort.ValueString(),
	}
}

// equalSettings reports whether two models hold the same pfSense settings (everything except computed values).
func (m FirewallNATPortForwardModel) equalSettings(o FirewallNATPortForwardModel) bool {
	return m.Interface.Equal(o.Interface) &&
		m.IPProtocol.Equal(o.IPProtocol) &&
		m.Protocol.Equal(o.Protocol) &&
		m.SourceAddress.Equal(o.SourceAddress) &&
		m.SourceNot.Equal(o.SourceNot) &&
		m.SourcePort.Equal(o.SourcePort) &&
		m.DestinationAddress.Equal(o.DestinationAddress) &&
		m.DestinationNot.Equal(o.DestinationNot) &&
		m.DestinationPort.Equal(o.DestinationPort) &&
		m.Target.Equal(o.Target) &&
		m.TargetPort.Equal(o.TargetPort) &&
		m.Description.Equal(o.Description) &&
		m.Disabled.Equal(o.Disabled) &&
		m.NoRDR.Equal(o.NoRDR) &&
		m.NATReflection.Equal(o.NATReflection) &&
		m.FilterRuleAssociation.Equal(o.FilterRuleAssociation)
}
