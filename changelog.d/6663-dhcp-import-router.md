### Fixed

- A subnet that the DHCP import makes now holds the router its scope hands out, as the subnet's gateway with a reserved row, as New Subnet does. Before, Next available offered the router's address to the next host. When the import links to an existing subnet it changes nothing and says if the router's address is free there. Next available also no longer offers a subnet's stored gateway when the subnet has no gateway row, so setting the gateway by hand protects the address in subnets imported earlier ([#6663](https://github.com/spatiumnorth/spatiumddi/issues/6663)).
