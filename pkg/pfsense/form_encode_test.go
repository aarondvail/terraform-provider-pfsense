package pfsense

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func TestEncodeFormValuesNumericOrder(t *testing.T) {
	t.Parallel()

	values := url.Values{"host": {"Vail-Docker"}, "save": {"Save"}}
	for i := range 52 {
		values.Set(fmt.Sprintf("aliashost%d", i), fmt.Sprintf("h%02d", i))
		values.Set(fmt.Sprintf("aliasdomain%d", i), "example.com")
	}

	encoded := encodeFormValues(values)

	var hosts []string

	for _, pair := range strings.Split(encoded, "&") {
		k, v, _ := strings.Cut(pair, "=")
		if strings.HasPrefix(k, "aliashost") {
			hosts = append(hosts, v)
		}
	}

	if len(hosts) != 52 {
		t.Fatalf("got %d hosts", len(hosts))
	}

	for i, h := range hosts {
		if want := fmt.Sprintf("h%02d", i); h != want {
			t.Fatalf("position %d: got %s, want %s", i, h, want)
		}
	}

	// Same content as the standard encoder, only the order differs.
	parsed, err := url.ParseQuery(encoded)
	if err != nil || parsed.Encode() != values.Encode() {
		t.Fatalf("content changed: %v", err)
	}
}

func TestEncodeFormValuesEscaping(t *testing.T) {
	t.Parallel()

	values := url.Values{"descr": {"a b&c=d By TerraForm"}, "x": {"1", "2"}}
	if got, want := encodeFormValues(values), values.Encode(); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
