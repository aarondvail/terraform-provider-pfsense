package pfsense

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
)

const (
	NATOutboundModeAutomatic = "automatic"
	NATOutboundModeHybrid    = "hybrid"
	NATOutboundModeAdvanced  = "advanced"
	NATOutboundModeDisabled  = "disabled"
)

var NATOutboundModes = []string{ //nolint:gochecknoglobals
	NATOutboundModeAutomatic, NATOutboundModeHybrid, NATOutboundModeAdvanced, NATOutboundModeDisabled,
}

// NATOutboundIPProtocols are the address families an outbound rule can be limited to.
var NATOutboundIPProtocols = []string{"inet", "inet6", "inet46"} //nolint:gochecknoglobals

// natOutboundReadCommand returns the outbound NAT mode and rules, in order.
const natOutboundReadCommand = "(function () { " + "$o = ['mode' => (string) config_get_path('nat/outbound/mode', 'automatic'), 'rules' => []]; " +
	"foreach ((config_get_path('nat/outbound/rule', []) ?: []) as $v) { if (is_array($v)) { $o['rules'][] = $v; } } " +
	"print_r(json_encode($o));" +
	" })();"

// natOutboundWriteCommandTemplate replaces the outbound NAT mode and rules in one config write. The new settings arrive
// base64-encoded JSON, so no value becomes PHP code. Fields Terraform does not model (labels, force_category) are kept
// for rules whose interface, source and description are unchanged, and created/updated are recorded like the GUI does.
const natOutboundWriteCommandTemplate = "(function () { " + "$n = json_decode(base64_decode('%s'), true); " +
	"$old = config_get_path('nat/outbound/rule', []) ?: []; $rules = []; " +
	"foreach ($n['rules'] as $r) { " +
	"foreach ($old as $k => $p) { if (is_array($p) && ($p['interface'] ?? '') == $r['interface'] && " +
	"($p['source']['network'] ?? '') == $r['source']['network'] && (string) ($p['descr'] ?? '') == (string) $r['descr']) { " +
	"foreach (['created', 'labels', 'force_category'] as $f) { if (isset($p[$f])) { $r[$f] = $p[$f]; } } " +
	"foreach (['ipprotocol','protocol','sourceport','dstport','target','target_subnet','natport','poolopts','source_hash_key'] as $f) { " +
	"if (!isset($r[$f]) && isset($p[$f]) && $p[$f] === '') { $r[$f] = ''; } } " +
	"$keep = $p; " +
	"unset($old[$k]); break; } } " +
	"if (!isset($r['created'])) { $r['created'] = make_config_revision_entry(null, 'Terraform'); } " +
	"$cmp = function ($x) { unset($x['created'], $x['updated']); ksort($x); return json_encode($x); }; " +
	"if (!isset($keep) || $cmp($keep) !== $cmp($r)) { $r['updated'] = make_config_revision_entry(null, 'Terraform'); } " +
	"elseif (isset($keep['updated'])) { $r['updated'] = $keep['updated']; } unset($keep); $rules[] = $r; } " +
	"config_set_path('nat/outbound/mode', $n['mode']); config_set_path('nat/outbound/rule', $rules); " +
	"$ok = write_config('Firewall: NAT: Outbound - saved by Terraform'); if ($ok) { mark_subsystem_dirty('natconf'); } " +
	"print_r(json_encode(['ok' => (bool) $ok]));" +
	" })();"

// NATOutboundRule is one outbound NAT (source NAT) rule. Empty strings mean "not set".
type NATOutboundRule struct {
	Interface       string
	IPProtocol      string
	Protocol        string
	Source          string
	SourcePort      string
	Destination     string
	DestinationNot  bool
	DestinationPort string
	Target          string
	TargetSubnet    string
	NATPort         string
	StaticNATPort   bool
	NoNAT           bool
	EIMNAT          bool
	PoolOptions     string
	SourceHashKey   string
	Description     string
	Disabled        bool
	NoSync          bool
}

// NATOutbound is the whole outbound NAT configuration: mode and the ordered rule list.
type NATOutbound struct {
	Mode  string
	Rules []NATOutboundRule
}

func (NATOutbound) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivFirewallNATOutbound},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivFirewallNATOutbound},
	}
}

type natOutboundAddressResponse struct {
	Any     *json.RawMessage `json:"any"`
	Network flexString       `json:"network"`
	Address flexString       `json:"address"`
	Not     *json.RawMessage `json:"not"`
}

func (a natOutboundAddressResponse) value() string {
	switch {
	case a.Any != nil:
		return NATPortForwardAddressAny
	case a.Network != "":
		return string(a.Network)
	case a.Address != "":
		return string(a.Address)
	default:
		return NATPortForwardAddressAny
	}
}

type natOutboundRuleResponse struct {
	Interface     flexString                 `json:"interface"`
	IPProtocol    flexString                 `json:"ipprotocol"`
	Protocol      flexString                 `json:"protocol"`
	Source        natOutboundAddressResponse `json:"source"`
	SourcePort    flexString                 `json:"sourceport"`
	Destination   natOutboundAddressResponse `json:"destination"`
	DstPort       flexString                 `json:"dstport"`
	Target        flexString                 `json:"target"`
	TargetSubnet  flexString                 `json:"target_subnet"`
	NATPort       flexString                 `json:"natport"`
	StaticNATPort *json.RawMessage           `json:"staticnatport"`
	NoNAT         *json.RawMessage           `json:"nonat"`
	EIMNAT        *json.RawMessage           `json:"eimnat"`
	PoolOptions   flexString                 `json:"poolopts"`
	SourceHashKey flexString                 `json:"source_hash_key"`
	Description   flexString                 `json:"descr"`
	Disabled      *json.RawMessage           `json:"disabled"`
	NoSync        *json.RawMessage           `json:"nosync"`
}

type natOutboundResponse struct {
	Mode  flexString                `json:"mode"`
	Rules []natOutboundRuleResponse `json:"rules"`
}

// isFlagSet reports whether a config flag element is set. pfSense tests these with isset(), so an empty element counts,
// but a JSON false or null (as left by some code paths) does not.
func isFlagSet(raw *json.RawMessage) bool {
	if raw == nil {
		return false
	}

	switch string(*raw) {
	case "null", "false":
		return false
	default:
		return true
	}
}

func parseNATOutbound(resp natOutboundResponse) NATOutbound {
	out := NATOutbound{Mode: string(resp.Mode), Rules: make([]NATOutboundRule, 0, len(resp.Rules))}
	if out.Mode == "" {
		out.Mode = NATOutboundModeAutomatic
	}

	for _, r := range resp.Rules {
		out.Rules = append(out.Rules, NATOutboundRule{
			Interface:       string(r.Interface),
			IPProtocol:      string(r.IPProtocol),
			Protocol:        string(r.Protocol),
			Source:          r.Source.value(),
			SourcePort:      string(r.SourcePort),
			Destination:     r.Destination.value(),
			DestinationNot:  r.Destination.Not != nil,
			DestinationPort: string(r.DstPort),
			Target:          string(r.Target),
			TargetSubnet:    string(r.TargetSubnet),
			NATPort:         string(r.NATPort),
			StaticNATPort:   isFlagSet(r.StaticNATPort),
			NoNAT:           isFlagSet(r.NoNAT),
			EIMNAT:          isFlagSet(r.EIMNAT),
			PoolOptions:     string(r.PoolOptions),
			SourceHashKey:   string(r.SourceHashKey),
			Description:     string(r.Description),
			Disabled:        isFlagSet(r.Disabled),
			NoSync:          isFlagSet(r.NoSync),
		})
	}

	return out
}

// configMap renders the rule the way pfSense's outbound NAT edit page stores it: the source always as "network", the
// destination as "any" or "network", flags only when set and optional strings only when not empty.
func (r NATOutboundRule) configMap() map[string]any {
	m := map[string]any{
		"interface": r.Interface,
		"source":    map[string]any{"network": r.Source},
		"descr":     r.Description,
	}

	destination := map[string]any{}
	if r.Destination == "" || r.Destination == NATPortForwardAddressAny {
		destination["any"] = ""
	} else {
		destination["network"] = r.Destination
	}

	if r.DestinationNot {
		destination["not"] = ""
	}

	m["destination"] = destination

	for key, value := range map[string]string{
		"ipprotocol":      r.IPProtocol,
		"protocol":        r.Protocol,
		"sourceport":      r.SourcePort,
		"dstport":         r.DestinationPort,
		"target":          r.Target,
		"target_subnet":   r.TargetSubnet,
		"natport":         r.NATPort,
		"poolopts":        r.PoolOptions,
		"source_hash_key": r.SourceHashKey,
	} {
		if value != "" {
			m[key] = value
		}
	}

	for key, value := range map[string]bool{
		"staticnatport": r.StaticNATPort,
		"nonat":         r.NoNAT,
		"eimnat":        r.EIMNAT,
		"disabled":      r.Disabled,
		"nosync":        r.NoSync,
	} {
		if value {
			m[key] = "" // pfSense stores flags as empty elements and tests them with isset()
		}
	}

	return m
}

func (o NATOutbound) validate() error {
	if !slices.Contains(NATOutboundModes, o.Mode) {
		return fmt.Errorf("%w, outbound NAT mode %q", ErrClientValidation, o.Mode)
	}

	for i, r := range o.Rules {
		if r.Interface == "" {
			return fmt.Errorf("%w, outbound NAT rule %d has no interface", ErrClientValidation, i)
		}

		if r.Source == "" {
			return fmt.Errorf("%w, outbound NAT rule %d has no source", ErrClientValidation, i)
		}

		if r.IPProtocol != "" && !slices.Contains(NATOutboundIPProtocols, r.IPProtocol) {
			return fmt.Errorf("%w, outbound NAT rule %d ip protocol %q", ErrClientValidation, i, r.IPProtocol)
		}
	}

	return nil
}

func natOutboundWriteCommand(o NATOutbound) (string, error) {
	rules := make([]map[string]any, 0, len(o.Rules))
	for _, r := range o.Rules {
		rules = append(rules, r.configMap())
	}

	data, err := json.Marshal(map[string]any{"mode": o.Mode, "rules": rules})
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(natOutboundWriteCommandTemplate, base64.StdEncoding.EncodeToString(data)), nil
}

func (pf *Client) getNATOutbound(ctx context.Context) (*NATOutbound, error) {
	var resp natOutboundResponse
	if err := pf.executePHPCommand(ctx, natOutboundReadCommand, &resp); err != nil {
		return nil, err
	}

	out := parseNATOutbound(resp)

	return &out, nil
}

func (pf *Client) GetNATOutbound(ctx context.Context) (*NATOutbound, error) {
	defer pf.read(&pf.mutexes.FirewallNATOutbound)()

	out, err := pf.getNATOutbound(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w outbound nat, %w", ErrGetOperationFailed, err)
	}

	return out, nil
}

// SetNATOutbound replaces the outbound NAT mode and rules. Changes take effect after ApplyNATOutboundChanges.
func (pf *Client) SetNATOutbound(ctx context.Context, req NATOutbound) (*NATOutbound, error) {
	defer pf.write(&pf.mutexes.FirewallNATOutbound)()

	if err := req.validate(); err != nil {
		return nil, fmt.Errorf("%w outbound nat, %w", ErrUpdateOperationFailed, err)
	}

	command, err := natOutboundWriteCommand(req)
	if err != nil {
		return nil, fmt.Errorf("%w outbound nat, %w", ErrUpdateOperationFailed, err)
	}

	var result struct {
		OK bool `json:"ok"`
	}

	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return nil, fmt.Errorf("%w outbound nat, %w", ErrUpdateOperationFailed, err)
	}

	if !result.OK {
		return nil, fmt.Errorf("%w outbound nat, pfSense did not write the config", ErrUpdateOperationFailed)
	}

	out, err := pf.getNATOutbound(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w outbound nat after updating, %w", ErrGetOperationFailed, err)
	}

	return out, nil
}

type NATOutboundChanges struct{}

func (NATOutboundChanges) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivFirewallNATOutbound},
	}
}

// ApplyNATOutboundChanges applies pending outbound NAT changes (the "Apply Changes" button on Firewall > NAT > Outbound).
func (pf *Client) ApplyNATOutboundChanges(ctx context.Context) error {
	pf.mutexes.FirewallNATApply.Lock()
	defer pf.mutexes.FirewallNATApply.Unlock()

	relativeURL := url.URL{Path: "firewall_nat_out.php"}
	values := url.Values{
		"apply": {"Apply Changes"},
	}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply) outbound nat changes, %w", ErrExecOperationFailed, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}
