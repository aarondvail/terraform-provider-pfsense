package pfsense

import "testing"

func TestMaskToPrefixLength(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"255.255.255.0": "24", "255.255.252.0": "22", "255.255.0.0": "16", "255.255.255.255": "32",
		"24": "24", "": "", "64": "64", "255.0.255.0": "255.0.255.0",
	} {
		if got := maskToPrefixLength(in); got != want {
			t.Errorf("maskToPrefixLength(%q) = %q, want %q", in, got, want)
		}
	}
}
