package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ action.Action              = (*FirewallNATApplyAction)(nil)
	_ action.ActionWithConfigure = (*FirewallNATApplyAction)(nil)
)

func NewFirewallNATApplyAction() action.Action { //nolint:ireturn
	return &FirewallNATApplyAction{}
}

type FirewallNATApplyAction struct {
	client *pfsense.Client
}

func (a *FirewallNATApplyAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_firewall_nat_apply", req.ProviderTypeName)
}

func (a *FirewallNATApplyAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Apply firewall NAT (and filter) changes.",
		MarkdownDescription: "Apply firewall NAT (and filter) changes." + privilegesMarkdown(pfsense.NATChanges{}),
	}
}

func (a *FirewallNATApplyAction) Configure(_ context.Context, req action.ConfigureRequest, resp *action.ConfigureResponse) {
	client, ok := configureActionClient(req, resp)
	if !ok {
		return
	}

	a.client = client
}

func (a *FirewallNATApplyAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	err := a.client.ApplyNATChanges(ctx)
	if addError(&resp.Diagnostics, "Error applying nat changes", err) {
		return
	}
}
