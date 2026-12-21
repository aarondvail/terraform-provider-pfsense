package pfsense

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

type DNSForwarderChanges struct{}

func (DNSForwarderChanges) Privileges() Privileges {
	return Privileges{
		Create: []string{PrivDNSForwarder},
	}
}

func (pf *Client) ApplyDNSForwarderChanges(ctx context.Context) error {
	pf.mutexes.DNSForwarderApply.Lock()
	defer pf.mutexes.DNSForwarderApply.Unlock()

	relativeURL := url.URL{Path: "services_dnsmasq.php"}
	values := url.Values{
		"apply": {"Apply Changes"},
	}

	resp, err := pf.call(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return fmt.Errorf("%w (apply) dns forwarder changes, %w", ErrExecOperationFailed, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}
