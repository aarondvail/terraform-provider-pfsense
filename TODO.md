# TODO list

- [X] Use HardwareAddr type for Static Mapping MAC Address
- [ ] Add interfaces data source
- [ ] Refactor Domain Override to consider domain and IP together
- [X] Rename IP Alias Entry "address" to "ip"
- [X] Rename "DHCPD" to "DHCP"
- [ ] Add provider docs for user permissions/group requirements
- [X] Add provider docs to explain concurrency errors
- [X] Add provider option to make all requests serial to minimize errors
- [X] Command data source
- [X] Command resource
- [ ] Validate DNS resolver config file with `unbound-checkconf` before saving
- [ ] Add struct equality checks to confirm update calls are successful
- [ ] Support apply/reload on destroy
- [ ] Firewall Alias entry resources (non-authoritative)
- [ ] Add timeouts
- [ ] Smoke test nil vs empty slice/string/etc
- [ ] Smoke test case where apply fails after change to host/domain override

## aarondvail fork

- [ ] OpenVPN clients and servers (so PIA-style tunnels can be adopted instead of built in the GUI)
- [ ] IPsec
- [ ] WireGuard (and clean up an unused WireGuard setup)
- [ ] DNS Forwarder host override delete: check pfSense's reply and retry when the box is busy (a delete during a large apply reported "still exists")
- [ ] Gateway: option to skip the monitor static route (`dpinger_dont_add_static_route`)
- [ ] Regenerate docs with `make docs` (pages for the fork's resources were rendered from the schema outside tfplugindocs)
