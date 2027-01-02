### Fixed

- The DHCP agent now keeps listening on an interface that goes down and comes back, or that is added while it runs: new-device detection, device profiling, the Router Advertisement watch and the DISCOVER watch no longer need a restart, and a lost interface is logged once. Kea also gets its socket back on an interface that was down or had no carrier when its configuration was last loaded, without a reload. Behind a bridge, one DHCP message is no longer counted once for every bridge port (#6154).
