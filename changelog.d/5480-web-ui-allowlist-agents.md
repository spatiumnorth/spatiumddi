### Fixed

- Appliance firewall: restricting the Web UI to an allow-list no longer cuts off remote DNS/DHCP agents and supervisors on 443. Every registered agent's and appliance's address is now added to the rendered 80/443 accept automatically (an empty list stays open to all), and the Web UI access card says so.
