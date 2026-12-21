package pfsense

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

const (
	NATPortForwardIPProtocolIPv4     = "inet"
	NATPortForwardIPProtocolIPv6     = "inet6"
	NATPortForwardIPProtocolIPv4IPv6 = "inet46"

	NATPortForwardAddressAny = "any"

	NATReflectionDefault = "default"
	NATReflectionEnable  = "enable"
	NATReflectionPureNAT = "purenat"
	NATReflectionDisable = "disable"

	NATFilterRuleAssociated = "associated"
	NATFilterRulePass       = "pass"
	NATFilterRuleNone       = "none"

	natAssociatedRuleIDPass = "pass"
)

// NATPortForwardIPProtocols lists the address families a port forward can match.
var NATPortForwardIPProtocols = []string{ //nolint:gochecknoglobals
	NATPortForwardIPProtocolIPv4,
	NATPortForwardIPProtocolIPv6,
	NATPortForwardIPProtocolIPv4IPv6,
}

// NATPortForwardProtocols lists the protocols the port forward edit page offers.
var NATPortForwardProtocols = []string{ //nolint:gochecknoglobals
	"tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "etherip", "ipv6", "igmp", "pim", "ospf", "sctp", "pfsync",
	"carp",
}

// NATPortForwardPortProtocols lists the protocols that take ports.
var NATPortForwardPortProtocols = []string{"tcp", "udp", "tcp/udp", "sctp"} //nolint:gochecknoglobals

var NATReflectionModes = []string{ //nolint:gochecknoglobals
	NATReflectionDefault, NATReflectionEnable, NATReflectionPureNAT, NATReflectionDisable,
}

var NATFilterRuleAssociations = []string{ //nolint:gochecknoglobals
	NATFilterRuleAssociated, NATFilterRulePass, NATFilterRuleNone,
}

// natPortForwardsCommand returns the port forward rules (nat/rule) as a JSON list. Each entry carries its config
// array index as "_id", which is the id the edit and delete pages expect.
const natPortForwardsCommand = "$o = []; foreach ((config_get_path('nat/rule', []) ?: []) as $k => $v) " +
	"{ if (!is_array($v)) { continue; } $v['_id'] = $k; $o[] = $v; } print_r(json_encode($o));"

// flexString accepts a JSON string or number.
type flexString string

func (f *flexString) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("null")) {
		*f = ""

		return nil
	}

	if len(data) > 0 && data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}

		*f = flexString(s)

		return nil
	}

	*f = flexString(string(data))

	return nil
}

type natAddressResponse struct {
	Any     *json.RawMessage `json:"any"`
	Network flexString       `json:"network"`
	Address flexString       `json:"address"`
	Not     *json.RawMessage `json:"not"`
	Port    flexString       `json:"port"`
}

type natPortForwardResponse struct {
	ControlID        json.Number        `json:"_id"`
	Disabled         *json.RawMessage   `json:"disabled"`
	NoRDR            *json.RawMessage   `json:"nordr"`
	Interface        flexString         `json:"interface"`
	IPProtocol       flexString         `json:"ipprotocol"`
	Protocol         flexString         `json:"protocol"`
	Source           natAddressResponse `json:"source"`
	Destination      natAddressResponse `json:"destination"`
	Target           flexString         `json:"target"`
	LocalPort        flexString         `json:"local-port"`
	Description      flexString         `json:"descr"`
	NATReflection    flexString         `json:"natreflection"`
	AssociatedRuleID flexString         `json:"associated-rule-id"`
}

// NATAddress is the source or destination match of a port forward. Address is "any", a pfSense network name such as
// "wanip" or "lan", an alias, an IP address or a CIDR.
type NATAddress struct {
	Address string
	Not     bool
	Port    string
}

// NATPortForward is a firewall NAT port forward (rdr) rule. A rule is identified by its interface, address family,
// protocol, destination address and destination port, which pfSense does not allow two rules to overlap on.
type NATPortForward struct {
	Interface             string
	IPProtocol            string
	Protocol              string
	Source                NATAddress
	Destination           NATAddress
	Target                string
	TargetPort            string
	Description           string
	Disabled              bool
	NoRDR                 bool
	NATReflection         string
	FilterRuleAssociation string
	AssociatedRuleID      string
	controlID             int
}

func (NATPortForward) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivFirewallNATPortForwardEdit},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivFirewallNATPortForwardEdit},
		Delete: []string{PrivDiagnosticsCommand, PrivFirewallNATPortForward},
	}
}

// NATPortForwardKey identifies a port forward rule.
type NATPortForwardKey struct {
	Interface          string
	IPProtocol         string
	Protocol           string
	DestinationAddress string
	DestinationPort    string
}

// String renders the key as an import identifier: interface,ip_protocol,protocol,destination_address,destination_port.
func (k NATPortForwardKey) String() string {
	return strings.Join([]string{k.Interface, k.IPProtocol, k.Protocol, k.DestinationAddress, k.DestinationPort}, ",")
}

func ParseNATPortForwardKey(id string) (NATPortForwardKey, error) {
	parts := strings.Split(id, ",")
	if len(parts) != 5 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" { //nolint:mnd
		return NATPortForwardKey{}, fmt.Errorf("%w, expected interface,ip_protocol,protocol,destination_address,destination_port, got %q", ErrUnableToParse, id)
	}

	return NATPortForwardKey{
		Interface:          parts[0],
		IPProtocol:         parts[1],
		Protocol:           parts[2],
		DestinationAddress: parts[3],
		DestinationPort:    parts[4],
	}, nil
}

func (pf NATPortForward) Key() NATPortForwardKey {
	return NATPortForwardKey{
		Interface:          pf.Interface,
		IPProtocol:         pf.IPProtocol,
		Protocol:           pf.Protocol,
		DestinationAddress: pf.Destination.Address,
		DestinationPort:    pf.Destination.Port,
	}
}

func (k NATPortForwardKey) matches(o NATPortForwardKey) bool {
	return k.Interface == o.Interface &&
		k.IPProtocol == o.IPProtocol &&
		strings.EqualFold(k.Protocol, o.Protocol) &&
		k.DestinationAddress == o.DestinationAddress &&
		k.DestinationPort == o.DestinationPort
}

// NATProtocolTakesPorts reports whether the protocol uses source, destination and target ports.
func NATProtocolTakesPorts(protocol string) bool {
	return slices.Contains(NATPortForwardPortProtocols, strings.ToLower(protocol))
}

type NATPortForwards []NATPortForward

func (pfs NATPortForwards) GetByKey(key NATPortForwardKey) (*NATPortForward, error) {
	var found []NATPortForward

	for _, rule := range pfs {
		if rule.Key().matches(key) {
			found = append(found, rule)
		}
	}

	switch len(found) {
	case 0:
		return nil, fmt.Errorf("port forward %w with key '%s'", ErrNotFound, key)
	case 1:
		return &found[0], nil
	default:
		return nil, fmt.Errorf("%w, %d port forwards match key '%s'", ErrUnableToParse, len(found), key)
	}
}

func parseNATAddress(resp natAddressResponse) NATAddress {
	var addr NATAddress

	switch {
	case resp.Any != nil:
		addr.Address = NATPortForwardAddressAny
	case resp.Network != "":
		addr.Address = string(resp.Network)
	case resp.Address != "":
		addr.Address = string(resp.Address)
	default:
		addr.Address = NATPortForwardAddressAny
	}

	addr.Not = resp.Not != nil
	addr.Port = string(resp.Port)

	return addr
}

func parseNATPortForwards(resps []natPortForwardResponse) (NATPortForwards, error) {
	rules := make(NATPortForwards, 0, len(resps))

	for _, resp := range resps {
		controlID, err := strconv.Atoi(resp.ControlID.String())
		if err != nil {
			return nil, fmt.Errorf("%w port forward response, control id, %w", ErrUnableToParse, err)
		}

		rule := NATPortForward{
			Interface:        string(resp.Interface),
			IPProtocol:       string(resp.IPProtocol),
			Protocol:         string(resp.Protocol),
			Source:           parseNATAddress(resp.Source),
			Destination:      parseNATAddress(resp.Destination),
			Target:           string(resp.Target),
			TargetPort:       string(resp.LocalPort),
			Description:      string(resp.Description),
			Disabled:         resp.Disabled != nil,
			NoRDR:            resp.NoRDR != nil,
			NATReflection:    string(resp.NATReflection),
			AssociatedRuleID: string(resp.AssociatedRuleID),
			controlID:        controlID,
		}

		if rule.IPProtocol == "" {
			rule.IPProtocol = NATPortForwardIPProtocolIPv4
		}

		if rule.NATReflection == "" {
			rule.NATReflection = NATReflectionDefault
		}

		switch {
		case rule.AssociatedRuleID == natAssociatedRuleIDPass:
			rule.FilterRuleAssociation = NATFilterRulePass
		case rule.AssociatedRuleID != "":
			rule.FilterRuleAssociation = NATFilterRuleAssociated
		default:
			rule.FilterRuleAssociation = NATFilterRuleNone
		}

		rules = append(rules, rule)
	}

	return rules, nil
}

func (pf *Client) getNATPortForwards(ctx context.Context) (NATPortForwards, error) {
	var resps []natPortForwardResponse
	if err := pf.executePHPCommand(ctx, natPortForwardsCommand, &resps); err != nil {
		return nil, err
	}

	return parseNATPortForwards(resps)
}

func (pf *Client) GetNATPortForwards(ctx context.Context) (*NATPortForwards, error) {
	defer pf.read(&pf.mutexes.FirewallNATPortForward)()

	rules, err := pf.getNATPortForwards(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w port forwards, %w", ErrGetOperationFailed, err)
	}

	return &rules, nil
}

func (pf *Client) GetNATPortForward(ctx context.Context, key NATPortForwardKey) (*NATPortForward, error) {
	defer pf.read(&pf.mutexes.FirewallNATPortForward)()

	rules, err := pf.getNATPortForwards(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w port forwards, %w", ErrGetOperationFailed, err)
	}

	rule, err := rules.GetByKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w port forward, %w", ErrGetOperationFailed, err)
	}

	return rule, nil
}

// natAddressKind is how the edit page needs an address posted.
type natAddressKind int

const (
	natAddressSpecial natAddressKind = iota // "any", "(self)", "wanip", "lan" and other pfSense network names.
	natAddressSingle                        // a host IP address or an alias.
	natAddressNetwork                       // a CIDR.
)

// natAliasesCommand reports which of the given names are aliases. The names are passed base64-encoded JSON so they
// never become PHP code.
func natAliasesCommand(names []string) (string, error) {
	data, err := json.Marshal(names)
	if err != nil {
		return "", err
	}

	encoded := base64.StdEncoding.EncodeToString(data)

	return "$n = json_decode(base64_decode('" + encoded + "'), true); $o = []; " +
		"foreach ($n as $x) { $o[$x] = is_alias($x); } print_r(json_encode($o));", nil
}

func isIPOrCIDR(value string) (natAddressKind, bool) {
	if _, err := netip.ParseAddr(value); err == nil {
		return natAddressSingle, true
	}

	if _, err := netip.ParsePrefix(value); err == nil {
		return natAddressNetwork, true
	}

	return natAddressSpecial, false
}

func (pf *Client) classifyNATAddresses(ctx context.Context, values ...string) (map[string]natAddressKind, error) {
	kinds := make(map[string]natAddressKind, len(values))

	var unknown []string

	for _, value := range values {
		if value == "" {
			continue
		}

		if value == NATPortForwardAddressAny {
			kinds[value] = natAddressSpecial

			continue
		}

		if kind, ok := isIPOrCIDR(value); ok {
			kinds[value] = kind

			continue
		}

		unknown = append(unknown, value)
	}

	if len(unknown) == 0 {
		return kinds, nil
	}

	command, err := natAliasesCommand(unknown)
	if err != nil {
		return nil, err
	}

	var aliases map[string]bool
	if err := pf.executePHPCommand(ctx, command, &aliases); err != nil {
		return nil, err
	}

	for _, value := range unknown {
		if aliases[value] {
			kinds[value] = natAddressSingle
		} else {
			kinds[value] = natAddressSpecial
		}
	}

	return kinds, nil
}

func splitNATPortRange(port string) (string, string) {
	if begin, end, ok := strings.Cut(port, "-"); ok {
		if _, err := strconv.Atoi(begin); err == nil {
			if _, err := strconv.Atoi(end); err == nil {
				return begin, end
			}
		}
	}

	return port, port
}

// natAddressFormValues fills the type/address/mask/not fields of the edit page for prefix "src" or "dst".
func natAddressFormValues(values url.Values, prefix string, addr NATAddress, kind natAddressKind) {
	switch kind {
	case natAddressSpecial:
		values.Set(prefix+"type", addr.Address)
		values.Set(prefix, addr.Address)
		values.Set(prefix+"mask", "")
	case natAddressNetwork:
		prefixValue := netip.MustParsePrefix(addr.Address)
		values.Set(prefix+"type", "network")
		values.Set(prefix, prefixValue.Addr().String())
		values.Set(prefix+"mask", strconv.Itoa(prefixValue.Bits()))
	case natAddressSingle:
		values.Set(prefix+"type", "single")
		values.Set(prefix, addr.Address)

		// pfSense appends "/mask" to anything that is not 32 (or 128 for an IPv6 address), aliases included.
		mask := "32"
		if ip, err := netip.ParseAddr(addr.Address); err == nil && ip.Is6() {
			mask = "128"
		}

		values.Set(prefix+"mask", mask)
	}

	if addr.Not {
		values.Set(prefix+"not", "yes")
	}
}

func natPortForwardFormValues(req NATPortForward, kinds map[string]natAddressKind, existing *NATPortForward) url.Values {
	values := url.Values{
		"interface":     {req.Interface},
		"ipprotocol":    {req.IPProtocol},
		"proto":         {req.Protocol},
		"descr":         {req.Description},
		"natreflection": {req.NATReflection},
		"save":          {"Save"},
	}

	natAddressFormValues(values, "src", req.Source, kinds[req.Source.Address])
	natAddressFormValues(values, "dst", req.Destination, kinds[req.Destination.Address])

	if NATProtocolTakesPorts(req.Protocol) {
		srcBegin, srcEnd := "any", "any"
		if req.Source.Port != "" {
			srcBegin, srcEnd = splitNATPortRange(req.Source.Port)
		}

		dstBegin, dstEnd := splitNATPortRange(req.Destination.Port)

		values.Set("srcbeginport", srcBegin)
		values.Set("srcendport", srcEnd)
		values.Set("dstbeginport", dstBegin)
		values.Set("dstendport", dstEnd)
		values.Set("localbeginport", req.TargetPort)
	}

	if req.Disabled {
		values.Set("disabled", "yes")
	}

	if req.NoRDR {
		values.Set("nordr", "yes")
	} else {
		if kinds[req.Target] == natAddressSpecial {
			values.Set("localtype", req.Target)
		} else {
			values.Set("localtype", "single")
		}

		values.Set("localip", req.Target)
	}

	if existing == nil {
		switch req.FilterRuleAssociation {
		case NATFilterRuleAssociated:
			values.Set("filter-rule-association", "add-associated")
		case NATFilterRulePass:
			values.Set("filter-rule-association", "pass")
		default:
			values.Set("filter-rule-association", "")
		}

		return values
	}

	// Editing: the page posts the current association id, "pass", "new" or "".
	switch req.FilterRuleAssociation {
	case NATFilterRuleAssociated:
		if existing.FilterRuleAssociation == NATFilterRuleAssociated {
			values.Set("associated-rule-id", existing.AssociatedRuleID)
		} else {
			values.Set("associated-rule-id", "new")
		}
	case NATFilterRulePass:
		values.Set("associated-rule-id", "pass")
	default:
		values.Set("associated-rule-id", "")
	}

	return values
}

func (pf *Client) createOrUpdateNATPortForward(ctx context.Context, req NATPortForward, existing *NATPortForward) error {
	kinds, err := pf.classifyNATAddresses(ctx, req.Source.Address, req.Destination.Address, req.Target)
	if err != nil {
		return err
	}

	relativeURL := url.URL{Path: "firewall_nat_edit.php"}
	values := natPortForwardFormValues(req, kinds, existing)

	if existing != nil {
		q := relativeURL.Query()
		q.Set("id", strconv.Itoa(existing.controlID))
		relativeURL.RawQuery = q.Encode()
		values.Set("id", strconv.Itoa(existing.controlID))
	}

	doc, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return err
	}

	return scrapeHTMLValidationErrors(doc)
}

func (pf *Client) CreateNATPortForward(ctx context.Context, req NATPortForward) (*NATPortForward, error) {
	defer pf.write(&pf.mutexes.FirewallNATPortForward)()

	if err := pf.createOrUpdateNATPortForward(ctx, req, nil); err != nil {
		return nil, fmt.Errorf("%w port forward, %w", ErrCreateOperationFailed, err)
	}

	rules, err := pf.getNATPortForwards(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w port forwards after creating, %w", ErrGetOperationFailed, err)
	}

	rule, err := rules.GetByKey(req.Key())
	if err != nil {
		return nil, fmt.Errorf("%w port forward after creating, %w", ErrGetOperationFailed, err)
	}

	return rule, nil
}

func (pf *Client) UpdateNATPortForward(ctx context.Context, req NATPortForward) (*NATPortForward, error) {
	defer pf.write(&pf.mutexes.FirewallNATPortForward)()

	rules, err := pf.getNATPortForwards(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w port forwards, %w", ErrGetOperationFailed, err)
	}

	existing, err := rules.GetByKey(req.Key())
	if err != nil {
		return nil, fmt.Errorf("%w port forward, %w", ErrGetOperationFailed, err)
	}

	if err := pf.createOrUpdateNATPortForward(ctx, req, existing); err != nil {
		return nil, fmt.Errorf("%w port forward, %w", ErrUpdateOperationFailed, err)
	}

	rules, err = pf.getNATPortForwards(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w port forwards after updating, %w", ErrGetOperationFailed, err)
	}

	rule, err := rules.GetByKey(req.Key())
	if err != nil {
		return nil, fmt.Errorf("%w port forward after updating, %w", ErrGetOperationFailed, err)
	}

	return rule, nil
}

func (pf *Client) DeleteNATPortForward(ctx context.Context, key NATPortForwardKey) error {
	defer pf.write(&pf.mutexes.FirewallNATPortForward)()

	rules, err := pf.getNATPortForwards(ctx)
	if err != nil {
		return fmt.Errorf("%w port forwards, %w", ErrGetOperationFailed, err)
	}

	existing, err := rules.GetByKey(key)
	if err != nil {
		return fmt.Errorf("%w port forward, %w", ErrGetOperationFailed, err)
	}

	relativeURL := url.URL{Path: "firewall_nat.php"}
	values := url.Values{
		"act": {"del"},
		"id":  {strconv.Itoa(existing.controlID)},
	}

	if _, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values); err != nil {
		return fmt.Errorf("%w port forward, %w", ErrDeleteOperationFailed, err)
	}

	rules, err = pf.getNATPortForwards(ctx)
	if err != nil {
		return fmt.Errorf("%w port forwards after deleting, %w", ErrGetOperationFailed, err)
	}

	if _, err := rules.GetByKey(key); err == nil {
		return fmt.Errorf("%w port forward, still exists", ErrDeleteOperationFailed)
	}

	return nil
}

type NATChanges struct{}

func (NATChanges) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivFirewallNATPortForward},
	}
}

// ApplyNATChanges applies pending NAT and filter changes (the "Apply Changes" button on Firewall > NAT).
func (pf *Client) ApplyNATChanges(ctx context.Context) error {
	pf.mutexes.FirewallNATApply.Lock()
	defer pf.mutexes.FirewallNATApply.Unlock()

	relativeURL := url.URL{Path: "firewall_nat.php"}
	values := url.Values{
		"apply": {"Apply Changes"},
	}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply) nat changes, %w", ErrExecOperationFailed, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}
