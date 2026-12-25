### Fixed

- **Retyping a host name in another case no longer publishes an address kept out of DNS** (#6424): Edit address with "None (remove DNS record)" still shown, and only the case of the name changed, wrote the A and PTR into the subnet's zone. A change of case is no DNS change, so the address stays out; it also no longer asks for confirmation of a shared name or is refused for a CNAME at that name.
