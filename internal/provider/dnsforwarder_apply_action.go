package provider

import (
	"context"
	"fmt"

	"github.com/hashicorp/terraform-plugin-framework/action"
	"github.com/hashicorp/terraform-plugin-framework/action/schema"
	"github.com/marshallford/terraform-provider-pfsense/pkg/pfsense"
)

var (
	_ action.Action              = (*DNSForwarderApplyAction)(nil)
	_ action.ActionWithConfigure = (*DNSForwarderApplyAction)(nil)
)

func NewDNSForwarderApplyAction() action.Action { //nolint:ireturn
	return &DNSForwarderApplyAction{}
}

type DNSForwarderApplyAction struct {
	client *pfsense.Client
}

func (a *DNSForwarderApplyAction) Metadata(_ context.Context, req action.MetadataRequest, resp *action.MetadataResponse) {
	resp.TypeName = fmt.Sprintf("%s_dnsforwarder_apply", req.ProviderTypeName)
}

func (a *DNSForwarderApplyAction) Schema(_ context.Context, _ action.SchemaRequest, resp *action.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description:         "Apply DNS forwarder configuration.",
		MarkdownDescription: "Apply DNS forwarder configuration." + privilegesMarkdown(pfsense.DNSForwarderChanges{}),
	}
}

func (a *DNSForwarderApplyAction) Configure(_ context.Context, req action.ConfigureRequest, resp *action.ConfigureResponse) {
	client, ok := configureActionClient(req, resp)
	if !ok {
		return
	}

	a.client = client
}

func (a *DNSForwarderApplyAction) Invoke(ctx context.Context, req action.InvokeRequest, resp *action.InvokeResponse) {
	err := a.client.ApplyDNSForwarderChanges(ctx)
	if addError(&resp.Diagnostics, "Error applying dns forwarder changes", err) {
		return
	}
}
