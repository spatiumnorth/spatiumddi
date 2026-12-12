### Fixed

- Appliance firewall: restricting the Web UI to an allow-list no longer cuts off remote DNS/DHCP agents and supervisors on 443. The address of each approved agent and appliance is now added to the rendered 80/443 accept (and the control-plane VIP's source ranges) automatically; an empty list stays open to all. A new agent outside the list still has to be let in to register, and the Web UI access card says so.
