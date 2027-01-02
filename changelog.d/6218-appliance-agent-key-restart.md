### Fixed

- **Appliance: a changed agent key now takes effect with the next reboot.** After `DNS_AGENT_KEY`, `DHCP_AGENT_KEY` or `LG_AGENT_KEY` was changed in `/etc/spatiumddi/.env`, the API usually went on using the old key, and an agent that already had the new one was refused until the API restarted again. The API and worker now restart once, by themselves, when a key changes ([#6218](https://github.com/spatiumnorth/spatiumddi/issues/6218)).
