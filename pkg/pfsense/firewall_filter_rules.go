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
	"strings"
)

// FirewallFilterFloating is the group name for floating rules.
const FirewallFilterFloating = "floating"

var FirewallFilterRuleTypes = []string{"pass", "block", "reject", "match"} //nolint:gochecknoglobals

var FirewallFilterIPProtocols = []string{"inet", "inet6", "inet46"} //nolint:gochecknoglobals

var FirewallFilterDirections = []string{"any", "in", "out"} //nolint:gochecknoglobals

var FirewallFilterStateTypes = []string{"keep state", "sloppy state", "synproxy state", "none"} //nolint:gochecknoglobals

// firewallFilterRulesReadCommandTemplate prints the rules of one group (an interface, interface group or "floating"),
// in order. Separators and rules linked to a port forward (associated-rule-id) are left out: pfSense manages those
// through the port forward.
const firewallFilterRulesReadCommandTemplate = "(function () { " + "$grp = base64_decode('%s'); $o = []; " +
	"foreach ((config_get_path('filter/rule', []) ?: []) as $r) { if (!is_array($r) || isset($r['separator'])) { continue; } " +
	"$rg = isset($r['floating']) ? 'floating' : ($r['interface'] ?? ''); if ($rg !== $grp) { continue; } " +
	"if (!empty($r['associated-rule-id'])) { continue; } $o[] = $r; } print_r(json_encode($o));" +
	" })();"

// firewallFilterRulesWriteCommandTemplate replaces the rules of one group. Rules linked to a port forward keep their
// position. Each new rule takes over the tracker, created time and unmodeled settings of the old rule it matches
// (first an identical rule, then one with the same description, then by position), so log tracker ids stay stable.
// Values arrive base64-encoded JSON, so none of them become PHP code.
const firewallFilterRulesWriteCommandTemplate = "(function () { " + "$n = json_decode(base64_decode('%s'), true); $grp = $n['group']; " +
	"$modeled = ['type','interface','ipprotocol','protocol','icmptype','source','destination','gateway','descr','disabled'," +
	"'log','tag','tagged','statetype','sched','direction','quick','floating']; " +
	"$others = []; $old = []; $assoc = []; $gi = 0; " +
	"foreach ((config_get_path('filter/rule', []) ?: []) as $r) { if (!is_array($r)) { continue; } " +
	"$rg = isset($r['floating']) ? 'floating' : ($r['interface'] ?? ''); " +
	"if (isset($r['separator']) || $rg !== $grp) { $others[] = $r; continue; } " +
	"if (!empty($r['associated-rule-id'])) { $assoc[$gi] = $r; } else { $old[] = $r; } $gi++; } " +
	"$flags = ['disabled','log','quick','floating']; " +
	"$key = function ($r) use ($modeled, $flags) { $k = []; foreach ($modeled as $f) { $v = $r[$f] ?? null; " +
	"if (in_array($f, $flags, true)) { $v = isset($r[$f]); } " +
	"elseif (is_array($v)) { $v = ['any' => isset($v['any']), 'address' => (($v['address'] ?? '') === '' ? null : $v['address']), " +
	"'network' => (($v['network'] ?? '') === '' ? null : $v['network']), 'not' => isset($v['not']), " +
	"'port' => (($v['port'] ?? '') === '' ? null : $v['port'])]; } " +
	"elseif ($v === '') { $v = null; } $k[$f] = $v; } return json_encode($k); }; " +
	"$addr = function ($v, $not, $port) { $a = []; if ($v === 'any') { $a['any'] = ''; } " +
	"elseif (is_ipaddr($v) || is_subnet($v) || is_alias($v)) { $a['address'] = $v; } else { $a['network'] = $v; } " +
	"if ($not) { $a['not'] = ''; } if ($port !== '') { $a['port'] = $port; } return $a; }; " +
	"$want = []; foreach ($n['rules'] as $w) { $r = ['type' => $w['type'], 'interface' => $w['interface'], " +
	"'source' => $addr($w['source'], $w['source_not'], $w['source_port']), " +
	"'destination' => $addr($w['destination'], $w['destination_not'], $w['destination_port']), 'descr' => $w['descr']]; " +
	"foreach (['ipprotocol','protocol','icmptype','gateway','tag','tagged','statetype','sched','direction'] as $f) { " +
	"if (($w[$f] ?? '') !== '') { $r[$f] = $w[$f]; } } " +
	"foreach (['disabled','log'] as $f) { if (!empty($w[$f])) { $r[$f] = ''; } } " +
	"if ($grp === 'floating') { $r['floating'] = 'yes'; } if (!empty($w['quick'])) { $r['quick'] = 'yes'; } $want[] = $r; } " +
	"$used = []; $match = array_fill(0, count($want), null); " +
	"foreach ($want as $i => $w) { foreach ($old as $j => $p) { if (!isset($used[$j]) && $key($p) === $key($w)) { $match[$i] = $j; $used[$j] = true; break; } } } " +
	"foreach ($want as $i => $w) { if ($match[$i] !== null || $w['descr'] === '') { continue; } " +
	"foreach ($old as $j => $p) { if (!isset($used[$j]) && ($p['descr'] ?? '') === $w['descr']) { $match[$i] = $j; $used[$j] = true; break; } } } " +
	"foreach ($want as $i => $w) { if ($match[$i] === null && isset($old[$i]) && !isset($used[$i])) { $match[$i] = $i; $used[$i] = true; } } " +
	"$trackers = []; foreach (config_get_path('filter/rule', []) as $r) { if (isset($r['tracker'])) { $trackers[(string) $r['tracker']] = true; } } " +
	"$next = (int) microtime(true); $new = []; " +
	"foreach ($want as $i => $w) { $r = []; if ($match[$i] !== null) { $p = $old[$match[$i]]; " +
	"foreach ($p as $f => $v) { if (!in_array($f, $modeled, true)) { $r[$f] = $v; } } } " +
	"foreach ($w as $f => $v) { $r[$f] = $v; } " +
	"if ($match[$i] !== null) { foreach (['ipprotocol','protocol','icmptype','gateway','tag','tagged','statetype','sched','direction'] as $f) { " +
	"if (!isset($r[$f]) && isset($p[$f]) && $p[$f] === '') { $r[$f] = ''; } } } " +
	"if (empty($r['tracker'])) { while (isset($trackers[(string) $next])) { $next++; } $r['tracker'] = (string) $next; $trackers[(string) $next] = true; } " +
	"if ($match[$i] === null && !isset($r['created'])) { $r['created'] = make_config_revision_entry(null, 'Terraform'); } " +
	"if ($match[$i] === null || $key($old[$match[$i]]) !== $key($w)) { $r['updated'] = make_config_revision_entry(null, 'Terraform'); } " +
	"$new[] = $r; } " +
	"$group = []; $total = count($new) + count($assoc); $mi = 0; " +
	"for ($i = 0; $i < $total; $i++) { if (isset($assoc[$i])) { $group[] = $assoc[$i]; unset($assoc[$i]); } elseif ($mi < count($new)) { $group[] = $new[$mi++]; } } " +
	"foreach ($assoc as $r) { $group[] = $r; } while ($mi < count($new)) { $group[] = $new[$mi++]; } " +
	"$list = array_merge($others, $group); " +
	"if (function_exists('set_filter_rules_list')) { set_filter_rules_list($list); } else { config_set_path('filter/rule', $list); } " +
	"$ok = write_config('Firewall: Rules - ' . $grp . ' saved by Terraform'); if ($ok) { mark_subsystem_dirty('filter'); } " +
	"print_r(json_encode(['ok' => (bool) $ok]));" +
	" })();"

// FirewallFilterRule is one firewall rule. Empty strings mean "not set".
type FirewallFilterRule struct {
	Type            string
	Interface       string
	IPProtocol      string
	Protocol        string
	ICMPType        string
	Source          string
	SourceNot       bool
	SourcePort      string
	Destination     string
	DestinationNot  bool
	DestinationPort string
	Gateway         string
	Description     string
	Disabled        bool
	Log             bool
	Tag             string
	Tagged          string
	StateType       string
	Schedule        string
	Direction       string
	Quick           bool
	Tracker         string
}

// FirewallFilterRules is the ordered rule list of one group: an interface, an interface group or "floating".
type FirewallFilterRules struct {
	Group string
	Rules []FirewallFilterRule
}

func (FirewallFilterRules) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDiagnosticsCommand, PrivFirewallRules},
		Read:   []string{PrivDiagnosticsCommand},
		Update: []string{PrivDiagnosticsCommand, PrivFirewallRules},
	}
}

type firewallFilterAddressResponse struct {
	Any     *json.RawMessage `json:"any"`
	Network flexString       `json:"network"`
	Address flexString       `json:"address"`
	Not     *json.RawMessage `json:"not"`
	Port    flexString       `json:"port"`
}

func (a firewallFilterAddressResponse) value() string {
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

type firewallFilterRuleResponse struct {
	Type        flexString                    `json:"type"`
	Interface   flexString                    `json:"interface"`
	IPProtocol  flexString                    `json:"ipprotocol"`
	Protocol    flexString                    `json:"protocol"`
	ICMPType    flexString                    `json:"icmptype"`
	Source      firewallFilterAddressResponse `json:"source"`
	Destination firewallFilterAddressResponse `json:"destination"`
	Gateway     flexString                    `json:"gateway"`
	Description flexString                    `json:"descr"`
	Disabled    *json.RawMessage              `json:"disabled"`
	Log         *json.RawMessage              `json:"log"`
	Tag         flexString                    `json:"tag"`
	Tagged      flexString                    `json:"tagged"`
	StateType   flexString                    `json:"statetype"`
	Schedule    flexString                    `json:"sched"`
	Direction   flexString                    `json:"direction"`
	Quick       *json.RawMessage              `json:"quick"`
	Tracker     flexString                    `json:"tracker"`
}

func parseFirewallFilterRules(group string, resps []firewallFilterRuleResponse) FirewallFilterRules {
	out := FirewallFilterRules{Group: group, Rules: make([]FirewallFilterRule, 0, len(resps))}

	for _, r := range resps {
		rule := FirewallFilterRule{
			Type:            string(r.Type),
			Interface:       string(r.Interface),
			IPProtocol:      string(r.IPProtocol),
			Protocol:        string(r.Protocol),
			ICMPType:        string(r.ICMPType),
			Source:          r.Source.value(),
			SourceNot:       r.Source.Not != nil,
			SourcePort:      string(r.Source.Port),
			Destination:     r.Destination.value(),
			DestinationNot:  r.Destination.Not != nil,
			DestinationPort: string(r.Destination.Port),
			Gateway:         string(r.Gateway),
			Description:     string(r.Description),
			Disabled:        isFlagSet(r.Disabled),
			Log:             isFlagSet(r.Log),
			Tag:             string(r.Tag),
			Tagged:          string(r.Tagged),
			StateType:       string(r.StateType),
			Schedule:        string(r.Schedule),
			Direction:       string(r.Direction),
			Quick:           isFlagSet(r.Quick),
			Tracker:         string(r.Tracker),
		}

		if rule.Type == "" {
			rule.Type = "pass"
		}

		out.Rules = append(out.Rules, rule)
	}

	return out
}

func (rs FirewallFilterRules) validate() error {
	if rs.Group == "" {
		return fmt.Errorf("%w, firewall rules need an interface", ErrClientValidation)
	}

	floating := rs.Group == FirewallFilterFloating

	for i, r := range rs.Rules {
		if !slices.Contains(FirewallFilterRuleTypes, r.Type) {
			return fmt.Errorf("%w, rule %d type %q", ErrClientValidation, i, r.Type)
		}

		if r.Type == "match" && !floating {
			return fmt.Errorf("%w, rule %d: 'match' rules are floating only", ErrClientValidation, i)
		}

		if r.IPProtocol != "" && !slices.Contains(FirewallFilterIPProtocols, r.IPProtocol) {
			return fmt.Errorf("%w, rule %d ip protocol %q", ErrClientValidation, i, r.IPProtocol)
		}

		if r.Source == "" || r.Destination == "" {
			return fmt.Errorf("%w, rule %d needs a source and a destination", ErrClientValidation, i)
		}

		if floating && r.Interface == "" {
			return fmt.Errorf("%w, floating rule %d needs interfaces", ErrClientValidation, i)
		}

	}

	return nil
}

func firewallFilterRulesWriteCommand(rs FirewallFilterRules) (string, error) {
	rules := make([]map[string]any, 0, len(rs.Rules))

	for _, r := range rs.Rules {
		iface := r.Interface
		if rs.Group != FirewallFilterFloating {
			iface = rs.Group
		}

		rules = append(rules, map[string]any{
			"type": r.Type, "interface": iface, "ipprotocol": r.IPProtocol, "protocol": r.Protocol, "icmptype": r.ICMPType,
			"source": r.Source, "source_not": r.SourceNot, "source_port": r.SourcePort,
			"destination": r.Destination, "destination_not": r.DestinationNot, "destination_port": r.DestinationPort,
			"gateway": r.Gateway, "descr": r.Description, "disabled": r.Disabled, "log": r.Log, "tag": r.Tag,
			"tagged": r.Tagged, "statetype": r.StateType, "sched": r.Schedule, "direction": r.Direction, "quick": r.Quick,
		})
	}

	data, err := json.Marshal(map[string]any{"group": rs.Group, "rules": rules})
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(firewallFilterRulesWriteCommandTemplate, base64.StdEncoding.EncodeToString(data)), nil
}

func (pf *Client) getFirewallFilterRules(ctx context.Context, group string) (*FirewallFilterRules, error) {
	command := fmt.Sprintf(firewallFilterRulesReadCommandTemplate, base64.StdEncoding.EncodeToString([]byte(group)))

	var resps []firewallFilterRuleResponse
	if err := pf.executePHPCommand(ctx, command, &resps); err != nil {
		return nil, err
	}

	out := parseFirewallFilterRules(group, resps)

	return &out, nil
}

func (pf *Client) GetFirewallFilterRules(ctx context.Context, group string) (*FirewallFilterRules, error) {
	defer pf.read(&pf.mutexes.FirewallFilterRules)()

	out, err := pf.getFirewallFilterRules(ctx, group)
	if err != nil {
		return nil, fmt.Errorf("%w firewall rules (%s), %w", ErrGetOperationFailed, group, err)
	}

	return out, nil
}

// SetFirewallFilterRules replaces the rules of one group. Changes take effect after ApplyFirewallFilterChanges.
func (pf *Client) SetFirewallFilterRules(ctx context.Context, req FirewallFilterRules) (*FirewallFilterRules, error) {
	defer pf.write(&pf.mutexes.FirewallFilterRules)()

	if err := req.validate(); err != nil {
		return nil, fmt.Errorf("%w firewall rules (%s), %w", ErrUpdateOperationFailed, req.Group, err)
	}

	command, err := firewallFilterRulesWriteCommand(req)
	if err != nil {
		return nil, fmt.Errorf("%w firewall rules (%s), %w", ErrUpdateOperationFailed, req.Group, err)
	}

	var result struct {
		OK bool `json:"ok"`
	}

	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return nil, fmt.Errorf("%w firewall rules (%s), %w", ErrUpdateOperationFailed, req.Group, err)
	}

	if !result.OK {
		return nil, fmt.Errorf("%w firewall rules (%s), pfSense did not write the config", ErrUpdateOperationFailed, req.Group)
	}

	out, err := pf.getFirewallFilterRules(ctx, req.Group)
	if err != nil {
		return nil, fmt.Errorf("%w firewall rules (%s) after updating, %w", ErrGetOperationFailed, req.Group, err)
	}

	return out, nil
}

type FirewallFilterChanges struct{}

func (FirewallFilterChanges) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivFirewallRules},
	}
}

// ApplyFirewallFilterChanges applies pending rule changes (the "Apply Changes" button on Firewall > Rules).
func (pf *Client) ApplyFirewallFilterChanges(ctx context.Context) error {
	pf.mutexes.FirewallFilterReload.Lock()
	defer pf.mutexes.FirewallFilterReload.Unlock()

	relativeURL := url.URL{Path: "firewall_rules.php"}
	values := url.Values{
		"apply": {"Apply Changes"},
	}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply) firewall rule changes, %w", ErrExecOperationFailed, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}

// FirewallFilterGroup returns the resource group of a raw rule interface value.
func FirewallFilterGroup(iface string, floating bool) string {
	if floating {
		return FirewallFilterFloating
	}

	return strings.TrimSpace(iface)
}
