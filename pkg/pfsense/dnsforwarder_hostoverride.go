package pfsense

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

// dnsForwarderHostOverridesCommand returns the DNS forwarder (dnsmasq) host overrides as a JSON list. Each entry carries
// its config array key as "_id", which is the id the edit and delete pages expect. The keys are not assumed to be
// sequential.
const dnsForwarderHostOverridesCommand = "$o = []; foreach ((config_get_path('dnsmasq/hosts', []) ?: []) as $k => $v) " +
	"{ if (!is_array($v)) { continue; } $v['_id'] = $k; $o[] = $v; } print_r(json_encode($o));"

type dnsForwarderHostOverrideResponse struct {
	ControlID   json.Number                   `json:"_id"`
	Host        string                        `json:"host"`
	Domain      string                        `json:"domain"`
	IPAddress   string                        `json:"ip"`
	Description string                        `json:"descr"`
	Aliases     hostOverrideAliasItemResponse `json:"aliases"`
}

// DNSForwarderHostOverride is a DNS forwarder (dnsmasq) host override. Unlike the DNS resolver, the forwarder takes a
// single IP address per override.
type DNSForwarderHostOverride struct {
	Host        string
	Domain      string
	IPAddress   netip.Addr
	Description string
	Aliases     []HostOverrideAlias
	controlID   int
}

func (DNSForwarderHostOverride) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivDNSForwarderEditHost},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivDNSForwarderEditHost},
		Delete: []string{PrivDiagnosticsCommand, PrivDNSForwarder},
	}
}

func (ho DNSForwarderHostOverride) FQDN() string {
	return strings.Join(removeEmptyStrings([]string{ho.Host, ho.Domain}), ".")
}

func (ho DNSForwarderHostOverride) StringifyIPAddress() string {
	return safeAddrString(ho.IPAddress)
}

func (ho *DNSForwarderHostOverride) SetHost(host string) error {
	ho.Host = host

	return nil
}

func (ho *DNSForwarderHostOverride) SetDomain(domain string) error {
	ho.Domain = domain

	return nil
}

func (ho *DNSForwarderHostOverride) SetIPAddress(ipAddress string) error {
	addr, err := netip.ParseAddr(ipAddress)
	if err != nil {
		return err
	}

	ho.IPAddress = addr

	return nil
}

func (ho *DNSForwarderHostOverride) SetDescription(description string) error {
	ho.Description = description

	return nil
}

type DNSForwarderHostOverrides []DNSForwarderHostOverride

func (hos DNSForwarderHostOverrides) GetByFQDN(fqdn string) (*DNSForwarderHostOverride, error) {
	for _, ho := range hos {
		if strings.EqualFold(ho.FQDN(), fqdn) {
			return &ho, nil
		}
	}

	return nil, fmt.Errorf("host override %w with fqdn '%s'", ErrNotFound, fqdn)
}

func (hos DNSForwarderHostOverrides) GetControlIDByFQDN(fqdn string) (*int, error) {
	ho, err := hos.GetByFQDN(fqdn)
	if err != nil {
		return nil, err
	}

	controlID := ho.controlID

	return &controlID, nil
}

func parseDNSForwarderHostOverrides(hoResp []dnsForwarderHostOverrideResponse) (DNSForwarderHostOverrides, error) {
	unableToParseResErr := fmt.Errorf("%w host override response", ErrUnableToParse)

	hostOverrides := make(DNSForwarderHostOverrides, 0, len(hoResp))
	for _, resp := range hoResp {
		var hostOverride DNSForwarderHostOverride

		controlID, err := strconv.Atoi(resp.ControlID.String())
		if err != nil {
			return nil, fmt.Errorf("%w, control id, %w", unableToParseResErr, err)
		}

		hostOverride.controlID = controlID

		if err := hostOverride.SetHost(resp.Host); err != nil {
			return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
		}

		if err := hostOverride.SetDomain(resp.Domain); err != nil {
			return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
		}

		if err := hostOverride.SetIPAddress(resp.IPAddress); err != nil {
			return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
		}

		if err := hostOverride.SetDescription(resp.Description); err != nil {
			return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
		}

		for _, aliasResp := range resp.Aliases.Item {
			var hostOverrideAlias HostOverrideAlias

			if err := hostOverrideAlias.SetHost(aliasResp.Host); err != nil {
				return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
			}

			if err := hostOverrideAlias.SetDomain(aliasResp.Domain); err != nil {
				return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
			}

			if err := hostOverrideAlias.SetDescription(aliasResp.Description); err != nil {
				return nil, fmt.Errorf("%w, %w", unableToParseResErr, err)
			}

			hostOverride.Aliases = append(hostOverride.Aliases, hostOverrideAlias)
		}

		hostOverrides = append(hostOverrides, hostOverride)
	}

	return hostOverrides, nil
}

func (pf *Client) getDNSForwarderHostOverrides(ctx context.Context) (*DNSForwarderHostOverrides, error) {
	var hoResp []dnsForwarderHostOverrideResponse
	if err := pf.executePHPCommand(ctx, dnsForwarderHostOverridesCommand, &hoResp); err != nil {
		return nil, err
	}

	hostOverrides, err := parseDNSForwarderHostOverrides(hoResp)
	if err != nil {
		return nil, err
	}

	return &hostOverrides, nil
}

func (pf *Client) GetDNSForwarderHostOverrides(ctx context.Context) (*DNSForwarderHostOverrides, error) {
	defer pf.read(&pf.mutexes.DNSForwarderHostOverride)()

	hostOverrides, err := pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w host overrides, %w", ErrGetOperationFailed, err)
	}

	return hostOverrides, nil
}

func (pf *Client) GetDNSForwarderHostOverride(ctx context.Context, fqdn string) (*DNSForwarderHostOverride, error) {
	defer pf.read(&pf.mutexes.DNSForwarderHostOverride)()

	hostOverrides, err := pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w host overrides, %w", ErrGetOperationFailed, err)
	}

	hostOverride, err := hostOverrides.GetByFQDN(fqdn)
	if err != nil {
		return nil, fmt.Errorf("%w host override, %w", ErrGetOperationFailed, err)
	}

	return hostOverride, nil
}

func dnsForwarderHostOverrideFormValues(hostOverrideReq DNSForwarderHostOverride) url.Values {
	values := url.Values{
		"host":   {hostOverrideReq.Host},
		"domain": {hostOverrideReq.Domain},
		"ip":     {hostOverrideReq.StringifyIPAddress()},
		"descr":  {hostOverrideReq.Description},
		"save":   {"Save"},
	}

	for index, alias := range hostOverrideReq.Aliases {
		values.Set(fmt.Sprintf("aliashost%d", index), alias.Host)
		values.Set(fmt.Sprintf("aliasdomain%d", index), alias.Domain)
		values.Set(fmt.Sprintf("aliasdescription%d", index), alias.Description)
	}

	return values
}

func (pf *Client) createOrUpdateDNSForwarderHostOverride(ctx context.Context, hostOverrideReq DNSForwarderHostOverride, controlID *int) error {
	relativeURL := url.URL{Path: "services_dnsmasq_edit.php"}
	values := dnsForwarderHostOverrideFormValues(hostOverrideReq)

	if controlID != nil {
		q := relativeURL.Query()
		q.Set("id", strconv.Itoa(*controlID))
		relativeURL.RawQuery = q.Encode()
	}

	doc, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return err
	}

	return scrapeHTMLValidationErrors(doc)
}

func (pf *Client) CreateDNSForwarderHostOverride(ctx context.Context, hostOverrideReq DNSForwarderHostOverride) (*DNSForwarderHostOverride, error) {
	defer pf.write(&pf.mutexes.DNSForwarderHostOverride)()

	if err := pf.createOrUpdateDNSForwarderHostOverride(ctx, hostOverrideReq, nil); err != nil {
		return nil, fmt.Errorf("%w host override, %w", ErrCreateOperationFailed, err)
	}

	hostOverrides, err := pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w host overrides after creating, %w", ErrGetOperationFailed, err)
	}

	hostOverride, err := hostOverrides.GetByFQDN(hostOverrideReq.FQDN())
	if err != nil {
		return nil, fmt.Errorf("%w host override after creating, %w", ErrGetOperationFailed, err)
	}

	return hostOverride, nil
}

func (pf *Client) UpdateDNSForwarderHostOverride(ctx context.Context, hostOverrideReq DNSForwarderHostOverride) (*DNSForwarderHostOverride, error) {
	defer pf.write(&pf.mutexes.DNSForwarderHostOverride)()

	hostOverrides, err := pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w host overrides, %w", ErrGetOperationFailed, err)
	}

	controlID, err := hostOverrides.GetControlIDByFQDN(hostOverrideReq.FQDN())
	if err != nil {
		return nil, fmt.Errorf("%w host override, %w", ErrGetOperationFailed, err)
	}

	if err := pf.createOrUpdateDNSForwarderHostOverride(ctx, hostOverrideReq, controlID); err != nil {
		return nil, fmt.Errorf("%w host override, %w", ErrUpdateOperationFailed, err)
	}

	hostOverrides, err = pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w host overrides after updating, %w", ErrGetOperationFailed, err)
	}

	hostOverride, err := hostOverrides.GetByFQDN(hostOverrideReq.FQDN())
	if err != nil {
		return nil, fmt.Errorf("%w host override after updating, %w", ErrGetOperationFailed, err)
	}

	return hostOverride, nil
}

func (pf *Client) deleteDNSForwarderHostOverride(ctx context.Context, controlID int) error {
	relativeURL := url.URL{Path: "services_dnsmasq.php"}
	values := url.Values{
		"type": {"host"},
		"act":  {"del"},
		"id":   {strconv.Itoa(controlID)},
	}

	_, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values)

	return err
}

func (pf *Client) DeleteDNSForwarderHostOverride(ctx context.Context, fqdn string) error {
	defer pf.write(&pf.mutexes.DNSForwarderHostOverride)()

	hostOverrides, err := pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return fmt.Errorf("%w host overrides, %w", ErrGetOperationFailed, err)
	}

	controlID, err := hostOverrides.GetControlIDByFQDN(fqdn)
	if err != nil {
		return fmt.Errorf("%w host override, %w", ErrGetOperationFailed, err)
	}

	if err := pf.deleteDNSForwarderHostOverride(ctx, *controlID); err != nil {
		return fmt.Errorf("%w host override, %w", ErrDeleteOperationFailed, err)
	}

	hostOverrides, err = pf.getDNSForwarderHostOverrides(ctx)
	if err != nil {
		return fmt.Errorf("%w host overrides after deleting, %w", ErrGetOperationFailed, err)
	}

	if _, err := hostOverrides.GetByFQDN(fqdn); err == nil {
		return fmt.Errorf("%w host override, still exists", ErrDeleteOperationFailed)
	}

	return nil
}
