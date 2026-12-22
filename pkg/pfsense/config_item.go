package pfsense

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// configItemKind describes where one kind of item lives in the pfSense config.
//
// List kinds are lists keyed by a field (schedules/schedule by "name"); map kinds are keyed by the element name
// (interfaces/lan, dhcpd/opt1).
type configItemKind struct {
	Kind     string
	Path     string
	List     bool
	KeyField string
}

var (
	configKindSchedule = configItemKind{Kind: "schedule", Path: "schedules/schedule", List: true, KeyField: "name"}    //nolint:gochecknoglobals
	configKindGateway  = configItemKind{Kind: "gateway", Path: "gateways/gateway_item", List: true, KeyField: "name"}  //nolint:gochecknoglobals
	configKindVLAN     = configItemKind{Kind: "vlan", Path: "vlans/vlan", List: true, KeyField: "vlanif"}              //nolint:gochecknoglobals
	configKindBridge   = configItemKind{Kind: "bridge", Path: "bridges/bridged", List: true, KeyField: "bridgeif"}     //nolint:gochecknoglobals
	configKindLAGG     = configItemKind{Kind: "lagg", Path: "laggs/lagg", List: true, KeyField: "laggif"}              //nolint:gochecknoglobals
	configKindIface    = configItemKind{Kind: "interface", Path: "interfaces"}                                         //nolint:gochecknoglobals
	configKindDHCPd    = configItemKind{Kind: "dhcpd", Path: "dhcpd"}                                                  //nolint:gochecknoglobals
	configKindDHCPd6   = configItemKind{Kind: "dhcpd6", Path: "dhcpdv6"}                                               //nolint:gochecknoglobals
	configKindGWGroup  = configItemKind{Kind: "gwgroup", Path: "gateways/gateway_group", List: true, KeyField: "name"} //nolint:gochecknoglobals
)

// configKindDHCP6Map is the DHCPv6 static mapping list of one interface, keyed by DUID.
func configKindDHCP6Map(iface string) configItemKind {
	return configItemKind{Kind: "dhcp6map", Path: "dhcpdv6/" + iface + "/staticmap", List: true, KeyField: "duid"}
}

// configItemPrelude decodes the request into $in inside a closure, so the command never touches pfSense globals
// (pfSense keeps its own settings in $g).
const configItemPrelude = "(function () { $in = json_decode(base64_decode('%s'), true); " +
	"$items = config_get_path($in['path'], []) ?: []; $idx = null; $old = null; " +
	"if ($in['list']) { foreach ($items as $i => $it) { if (is_array($it) && (string) ($it[$in['keyfield']] ?? '') === $in['key']) { $idx = $i; $old = $it; break; } } } " +
	"elseif (isset($items[$in['key']]) && is_array($items[$in['key']])) { $idx = $in['key']; $old = $items[$in['key']]; } "

// configItemReadBody prints {"found": bool, "item": {...}}.
const configItemReadBody = "print_r(json_encode(['found' => $old !== null, 'item' => $old ?? new stdClass()])); })();"

// configItemListBody prints every item of a list kind, or every element of a map kind keyed by name.
const configItemListBody = "print_r(json_encode($items ?: new stdClass())); })();"

// configItemWriteBody applies $in['set'] (null keeps an empty element if one was there, otherwise unsets) and
// $in['flags'] (true = empty element, false = unset) to the item, leaving every other field as it was. It only writes
// the config when something changed, then runs the kind's own follow-up the way the matching GUI page does.
const configItemWriteBody = "$created = ($old === null); $new = $old ?? ($in['list'] ? [$in['keyfield'] => $in['key']] : []); $prev = $new; " +
	"foreach ($in['set'] as $f => $v) { if ($v === null) { if (!(isset($new[$f]) && $new[$f] === '')) { unset($new[$f]); } } else { $new[$f] = $v; } } " +
	"foreach ($in['flags'] as $f => $v) { if ($v) { if (!isset($new[$f])) { $new[$f] = ''; } } else { unset($new[$f]); } } " +
	"$changed = $created || json_encode($new) !== json_encode($prev); $applied = false; " +
	"if ($changed) { " +
	"if ($in['kind'] === 'interface') { $tal = file_exists(g_get('tmp_path') . '/.interfaces.apply') ? unserialize_data(file_get_contents(g_get('tmp_path') . '/.interfaces.apply'), []) : []; " +
	"if (!isset($tal[$in['key']])) { array_set_path($tal, $in['key'] . '/ifcfg', $old ?? []); array_set_path($tal, $in['key'] . '/ppps', config_get_path('ppps/ppp', [])); } " +
	"file_put_contents(g_get('tmp_path') . '/.interfaces.apply', serialize($tal)); } " +
	"if ($in['kind'] === 'schedule' && empty($new['schedlabel'])) { $new['schedlabel'] = uniqid(); } " +
	"if ($in['list']) { if ($idx === null) { $items[] = $new; } else { $items[$idx] = $new; } } else { $items[$in['key']] = $new; } " +
	"config_set_path($in['path'], $items); " +
	"if (!write_config('Terraform: ' . $in['kind'] . ' ' . $in['key'] . ' saved')) { print_r(json_encode(['ok' => false])); return; } " +
	"switch ($in['kind']) { case 'interface': mark_subsystem_dirty('interfaces'); break; case 'dhcpd': mark_subsystem_dirty('dhcpd'); break; case 'dhcpd6': case 'dhcp6map': mark_subsystem_dirty('dhcpd6'); break; " +
	"case 'gateway': mark_subsystem_dirty('staticroutes'); break; case 'gwgroup': mark_subsystem_dirty('staticroutes'); mark_subsystem_dirty('gwgroup.' . $in['key']); break; } " +
	"if ($in['apply']) { switch ($in['kind']) { " +
	"case 'vlan': interface_vlan_configure($new); $applied = true; break; " +
	"case 'bridge': interface_bridge_configure($new); $applied = true; break; " +
	"case 'lagg': interface_lagg_configure($new); $applied = true; break; } } } " +
	"print_r(json_encode(['ok' => true, 'changed' => $changed, 'applied' => $applied])); })();"

// configItemDeleteBody removes the item after checking nothing still uses it, then tears down what the GUI tears
// down on delete.
const configItemDeleteBody = "if ($old === null) { print_r(json_encode(['ok' => true, 'missing' => true])); return; } $k = $in['key']; $used = []; " +
	"$has = function ($list, $v) { return in_array($v, array_map('trim', explode(',', (string) $list)), true); }; " +
	"switch ($in['kind']) { " +
	"case 'schedule': if (is_schedule_inuse($k)) { $used[] = 'firewall rules'; } break; " +
	"case 'gateway': foreach (config_get_path('filter/rule', []) as $r) { if (($r['gateway'] ?? '') === $k) { $used[] = 'firewall rule ' . ($r['descr'] ?? ''); } } " +
	"foreach (config_get_path('staticroutes/route', []) as $r) { if (($r['gateway'] ?? '') === $k) { $used[] = 'static route ' . ($r['network'] ?? ''); } } " +
	"foreach (config_get_path('interfaces', []) as $n => $c) { if (($c['gateway'] ?? '') === $k || ($c['gatewayv6'] ?? '') === $k) { $used[] = 'interface ' . $n; } } " +
	"foreach (config_get_path('gateways/gateway_group', []) as $gg) { foreach ((array) ($gg['item'] ?? []) as $it) { if (strpos($it, $k . '|') === 0) { $used[] = 'gateway group ' . $gg['name']; } } } break; " +
	"case 'gwgroup': foreach (config_get_path('filter/rule', []) as $r) { if (($r['gateway'] ?? '') === $k) { $used[] = 'firewall rule ' . ($r['descr'] ?? ''); } } " +
	"foreach (['defaultgw4', 'defaultgw6'] as $d) { if (config_get_path('gateways/' . $d, '') === $k) { $used[] = 'default gateway (' . $d . ')'; } } " +
	"foreach (config_get_path('staticroutes/route', []) as $r) { if (($r['gateway'] ?? '') === $k) { $used[] = 'static route ' . ($r['network'] ?? ''); } } " +
	"foreach (['openvpn/openvpn-client', 'openvpn/openvpn-server', 'ipsec/phase1', 'dyndnses/dyndns', 'dnsupdates/dnsupdate'] as $pth) { foreach (config_get_path($pth, []) as $o) { if (($o['interface'] ?? '') === $k) { $used[] = $pth . ' ' . ($o['description'] ?? $o['descr'] ?? ''); } } } break; " +
	"case 'vlan': case 'lagg': case 'bridge': foreach (config_get_path('interfaces', []) as $n => $c) { if (($c['if'] ?? '') === $k) { $used[] = 'interface ' . $n; } } " +
	"foreach (config_get_path('vlans/vlan', []) as $v) { if (($v['if'] ?? '') === $k) { $used[] = 'VLAN ' . $v['vlanif']; } } " +
	"foreach (config_get_path('laggs/lagg', []) as $l) { if ($has($l['members'] ?? '', $k)) { $used[] = 'LAGG ' . $l['laggif']; } } break; " +
	"case 'interface': foreach (config_get_path('filter/rule', []) as $r) { if ($has($r['interface'] ?? '', $k)) { $used[] = 'firewall rules'; break; } } " +
	"foreach (config_get_path('nat/rule', []) as $r) { if (($r['interface'] ?? '') === $k) { $used[] = 'port forwards'; break; } } " +
	"foreach (config_get_path('nat/outbound/rule', []) as $r) { if (($r['interface'] ?? '') === $k) { $used[] = 'outbound NAT'; break; } } " +
	"foreach (config_get_path('gateways/gateway_item', []) as $gw) { if (($gw['interface'] ?? '') === $k) { $used[] = 'gateway ' . $gw['name']; } } " +
	"foreach (config_get_path('bridges/bridged', []) as $b) { if ($has($b['members'] ?? '', $k)) { $used[] = 'bridge ' . $b['bridgeif']; } } " +
	"if (config_path_enabled('dhcpd/' . $k)) { $used[] = 'DHCP server'; } if (config_path_enabled('dhcpdv6/' . $k)) { $used[] = 'DHCPv6 server'; } " +
	"foreach (config_get_path('interfaces', []) as $n => $c) { if (($c['track6-interface'] ?? '') === $k) { $used[] = 'interface ' . $n . ' (tracks its IPv6 prefix)'; } } break; } " +
	"if (!empty($used)) { print_r(json_encode(['ok' => false, 'inuse' => array_values(array_unique($used))])); return; } " +
	"if ($in['kind'] === 'interface') { interface_bring_down($k, true); } " +
	"if (in_array($in['kind'], ['vlan', 'bridge', 'lagg'], true)) { pfSense_interface_destroy($k); } " +
	"if ($in['list']) { unset($items[$idx]); $items = array_values($items); } else { unset($items[$k]); } " +
	"config_set_path($in['path'], $items); if ($in['kind'] === 'interface') { config_del_path('dhcpd/' . $k); config_del_path('dhcpdv6/' . $k); } if ($in['kind'] === 'dhcp6map') { mark_subsystem_dirty('dhcpd6'); } " +
	"$ok = write_config('Terraform: ' . $in['kind'] . ' ' . $k . ' deleted'); " +
	"if ($ok && in_array($in['kind'], ['schedule', 'gateway', 'gwgroup', 'interface'], true)) { filter_configure(); } " +
	"print_r(json_encode(['ok' => (bool) $ok])); })();"

type configItemRequest struct {
	Kind     string          `json:"kind"`
	Path     string          `json:"path"`
	List     bool            `json:"list"`
	KeyField string          `json:"keyfield"`
	Key      string          `json:"key"`
	Set      map[string]any  `json:"set"`
	Flags    map[string]bool `json:"flags"`
	Apply    bool            `json:"apply"`
}

type configItemResult struct {
	OK      bool     `json:"ok"`
	Changed bool     `json:"changed"`
	Applied bool     `json:"applied"`
	Missing bool     `json:"missing"`
	InUse   []string `json:"inuse"`
}

var ErrConfigItemInUse = errors.New("still in use")

func configItemCommand(body string, req configItemRequest) (string, error) {
	if req.Set == nil {
		req.Set = map[string]any{}
	}

	if req.Flags == nil {
		req.Flags = map[string]bool{}
	}

	data, err := json.Marshal(req)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf(configItemPrelude, base64.StdEncoding.EncodeToString(data)) + body, nil
}

func (k configItemKind) request(key string) configItemRequest {
	return configItemRequest{Kind: k.Kind, Path: k.Path, List: k.List, KeyField: k.KeyField, Key: key}
}

// getConfigItem returns the raw item, or ErrNotFound.
func (pf *Client) getConfigItem(ctx context.Context, kind configItemKind, key string) (map[string]json.RawMessage, error) {
	command, err := configItemCommand(configItemReadBody, kind.request(key))
	if err != nil {
		return nil, err
	}

	var resp struct {
		Found bool                       `json:"found"`
		Item  map[string]json.RawMessage `json:"item"`
	}

	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, err
	}

	if !resp.Found {
		return nil, fmt.Errorf("%s '%s' %w", kind.Kind, key, ErrNotFound)
	}

	return resp.Item, nil
}

// listConfigItems returns every item of a kind as raw JSON: a list for list kinds, an object for map kinds.
func (pf *Client) listConfigItems(ctx context.Context, kind configItemKind) (json.RawMessage, error) {
	command, err := configItemCommand(configItemListBody, kind.request(""))
	if err != nil {
		return nil, err
	}

	var raw json.RawMessage
	if err := pf.executePHPCommand(ctx, command, &raw); err != nil {
		return nil, err
	}

	return raw, nil
}

func (pf *Client) setConfigItem(ctx context.Context, req configItemRequest) (*configItemResult, error) {
	command, err := configItemCommand(configItemWriteBody, req)
	if err != nil {
		return nil, err
	}

	var result configItemResult
	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return nil, err
	}

	if !result.OK {
		return nil, fmt.Errorf("%w, pfSense did not write the config", ErrServerValidation)
	}

	return &result, nil
}

func (pf *Client) deleteConfigItem(ctx context.Context, kind configItemKind, key string) error {
	command, err := configItemCommand(configItemDeleteBody, kind.request(key))
	if err != nil {
		return err
	}

	var result configItemResult
	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return err
	}

	if len(result.InUse) > 0 {
		return fmt.Errorf("%s '%s' %w by: %v", kind.Kind, key, ErrConfigItemInUse, result.InUse)
	}

	if !result.OK {
		return fmt.Errorf("%w, pfSense did not write the config", ErrServerValidation)
	}

	return nil
}

// postApply presses a page's "Apply Changes" button.
func (pf *Client) postApply(ctx context.Context, page string) error {
	relativeURL := url.URL{Path: page}
	values := url.Values{"apply": {"Apply Changes"}}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply %s), %w", ErrExecOperationFailed, page, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}

// raw helpers for parsing config items.

func rawString(item map[string]json.RawMessage, key string) string {
	v, ok := item[key]
	if !ok {
		return ""
	}

	var f flexString
	if err := json.Unmarshal(v, &f); err != nil {
		return ""
	}

	return string(f)
}

func rawFlag(item map[string]json.RawMessage, key string) bool {
	v, ok := item[key]
	if !ok {
		return false
	}

	raw := json.RawMessage(v)

	return isFlagSet(&raw)
}

// rawStrings reads a repeated element (pfSense stores it as a list, or a single string when there is one).
func rawStrings(item map[string]json.RawMessage, key string) []string {
	v, ok := item[key]
	if !ok {
		return nil
	}

	var list []flexString
	if err := json.Unmarshal(v, &list); err == nil {
		out := make([]string, 0, len(list))
		for _, s := range list {
			if s != "" {
				out = append(out, string(s))
			}
		}

		return out
	}

	if s := rawString(item, key); s != "" {
		return []string{s}
	}

	return nil
}

func rawObject(item map[string]json.RawMessage, key string) map[string]json.RawMessage {
	v, ok := item[key]
	if !ok {
		return map[string]json.RawMessage{}
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(v, &obj); err != nil {
		return map[string]json.RawMessage{}
	}

	return obj
}

// setOrNil turns "" into nil, which the write command treats as "not set".
func setOrNil(s string) any {
	if s == "" {
		return nil
	}

	return s
}

// listOrNil turns an empty list into nil.
func listOrNil(list []string) any {
	if len(list) == 0 {
		return nil
	}

	return list
}
