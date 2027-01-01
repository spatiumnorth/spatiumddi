### Fixed

- An open DHCP packet-loss alert no longer ends with a bare number such as "[now: 2875]". Its message gives the current loss and the current count of answered DISCOVERs in its sentences, and names the worst loss when it was higher ("lost 2100 packet(s) in the last 15 min, 5125 at its worst"). The DHCP DISCOVER flood alert and the DNS NXDOMAIN, query-rate and rate-limit alerts do the same (#6350).
