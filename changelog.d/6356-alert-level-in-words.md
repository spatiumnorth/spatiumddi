### Fixed

- An open "subnet nearly full" or "DHCP pool nearly full" alert no longer ends with bare numbers such as "[now: 85.0% / 216]". Its message gives the current numbers in its sentences and names the worst value when it was worse ("utilisation 85.0%, 93.0% at its worst (threshold 80%)"). The voice lease count, stale IP count and node pressure alerts do the same, and the DNS memory pressure alert shows the latest estimate (#6356).
