### Fixed

- **The audit log records how a directory administrator signs in** (#7467). Changes to accounts, the appliance firewall, backup destinations and restores, alert rules, conformity policies, DNS threat mutes, Wake-on-LAN runs and some others were recorded, and forwarded, with the source `local` when the person had signed in through LDAP, OIDC, SAML, RADIUS or TACACS+. The test event of an audit forwarding target did the same. Rows written before this fix are not changed.
