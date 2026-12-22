package pfsense

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// InterfaceStatus is what Status > Interfaces shows for one interface, read live (not from the config).
type InterfaceStatus struct {
	Name          string `json:"name"`
	Device        string `json:"hwif"`
	Status        string `json:"status"`
	MACAddress    string `json:"macaddr"`
	IPv4Address   string `json:"ipaddr"`
	IPv4Prefix    string `json:"subnet"`
	IPv4Gateway   string `json:"gateway"`
	IPv6Address   string `json:"ipaddrv6"`
	IPv6Prefix    string `json:"subnetv6"`
	IPv6LinkLocal string `json:"linklocal"`
	IPv6Gateway   string `json:"gatewayv6"`
}

func (InterfaceStatus) Privileges() Privileges {
	return Privileges{Read: []string{PrivDiagnosticsCommand}}
}

// get_interface_info returns false for unknown interfaces; values are cast to strings (some are ints or false).
const interfaceStatusCommand = "(function () { $n = base64_decode('%s'); " +
	"if (!array_key_exists($n, config_get_path('interfaces', []))) { print_r(json_encode(['found' => false])); return; } " +
	"$i = get_interface_info($n); if (!is_array($i)) { $i = []; } $out = ['found' => true, 'name' => $n]; " +
	"foreach (['hwif', 'status', 'macaddr', 'ipaddr', 'subnet', 'gateway', 'ipaddrv6', 'subnetv6', 'linklocal', 'gatewayv6'] as $k) { " +
	"$v = $i[$k] ?? ''; $out[$k] = (is_string($v) || is_int($v)) ? (string)$v : ''; } " +
	"$out['linklocal'] = preg_replace('/%%.*$/', '', $out['linklocal']); print_r(json_encode($out)); })();"

func interfaceStatusPHP(name string) string {
	return fmt.Sprintf(interfaceStatusCommand, base64.StdEncoding.EncodeToString([]byte(name)))
}

func (pf *Client) GetInterfaceStatus(ctx context.Context, name string) (*InterfaceStatus, error) {
	var raw map[string]json.RawMessage
	if err := pf.executePHPCommand(ctx, interfaceStatusPHP(name), &raw); err != nil {
		return nil, fmt.Errorf("%w interface status, %w", ErrGetOperationFailed, err)
	}

	var found bool
	if err := json.Unmarshal(raw["found"], &found); err != nil || !found {
		return nil, fmt.Errorf("%w interface status '%s', %w", ErrGetOperationFailed, name, ErrNotFound)
	}

	data, _ := json.Marshal(raw)

	var s InterfaceStatus
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%w interface status, %w", ErrUnableToParse, err)
	}

	s.IPv4Prefix = maskToPrefixLength(s.IPv4Prefix)
	s.IPv6Prefix = maskToPrefixLength(s.IPv6Prefix)

	return &s, nil
}

// maskToPrefixLength turns a dotted netmask ("255.255.255.0", what pfSense reports for DHCP) into a prefix
// length ("24"); a prefix length or anything else is returned as it is.
func maskToPrefixLength(v string) string {
	if !strings.Contains(v, ".") {
		return v
	}

	ip := net.ParseIP(v).To4()
	if ip == nil {
		return v
	}

	ones, bits := net.IPMask(ip).Size()
	if bits == 0 {
		return v // not a contiguous mask
	}

	return strconv.Itoa(ones)
}
