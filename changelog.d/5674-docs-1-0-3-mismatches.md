### Fixed

- **Docs: six more passages now match what 1.0.3 does.** APPLIANCE.md and the 1.0.3 release notes name the real places (BGP peers are under Network & Host → MetalLB; Features & Integrations is the sidebar page, not a Settings section), API.md and AUTH.md give each way in as it is (appliance: the installer's web UI password, no forced change; Compose and Helm: `admin` / `admin` with a forced change), and TOPOLOGIES.md, DEVELOPMENT.md and GETTING_STARTED.md say to set `DNS_AGENT_KEY` and `DHCP_AGENT_KEY` before turning on the DNS and DHCP Compose profiles (#5674).
