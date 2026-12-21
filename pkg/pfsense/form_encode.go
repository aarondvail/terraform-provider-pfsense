package pfsense

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// splitTrailingNumber splits "aliashost12" into ("aliashost", 12, true).
func splitTrailingNumber(key string) (string, int, bool) {
	i := len(key)
	for i > 0 && key[i-1] >= '0' && key[i-1] <= '9' {
		i--
	}

	if i == len(key) {
		return key, 0, false
	}

	n, err := strconv.Atoi(key[i:])
	if err != nil {
		return key, 0, false
	}

	return key[:i], n, true
}

// compareFormKeys orders keys alphabetically, except that keys sharing a prefix and ending in a number are ordered by
// that number: aliashost2 before aliashost10.
func compareFormKeys(a, b string) int {
	pa, na, oka := splitTrailingNumber(a)
	pb, nb, okb := splitTrailingNumber(b)

	if oka && okb && pa == pb {
		return na - nb
	}

	return strings.Compare(a, b)
}

// encodeFormValues is url.Values.Encode with numbered fields in numeric order. pfSense pages that collect repeated
// fields (aliashost0, aliashost1, ...) by walking $_POST keep them in the order they were sent, and Encode's plain
// sort would put aliashost10 before aliashost2, so rows past the tenth come back in a different order.
func encodeFormValues(values url.Values) string {
	if values == nil {
		return ""
	}

	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}

	slices.SortFunc(keys, compareFormKeys)

	var buf strings.Builder

	for _, k := range keys {
		keyEscaped := url.QueryEscape(k)
		for _, v := range values[k] {
			if buf.Len() > 0 {
				buf.WriteByte('&')
			}

			buf.WriteString(keyEscaped)
			buf.WriteByte('=')
			buf.WriteString(url.QueryEscape(v))
		}
	}

	return buf.String()
}
