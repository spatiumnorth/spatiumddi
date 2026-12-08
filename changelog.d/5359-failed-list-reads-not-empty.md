### Fixed

- A failed list read no longer reads as an empty install. API Tokens, Sessions, Auth Providers (and its group mappings), Conformity (results, summary and the policy editor's check list), the OUI Vendor Lookup status, and about twenty more lists across DHCP, DNS, IPAM, VLANs, ASNs and the Meraki / PAN-OS / Fortinet mirrors now say the list could not be read instead of "No tokens yet", "No sessions match the current filter", "No providers configured" and the like (#5359).
