### Fixed

- Kea 3.2.1 no longer uses a whole CPU core after a network interface it listens on goes down (#6224). It used to keep doing so after the link came back, until a DHCP request arrived on that interface or Kea reloaded. Kea now logs one "Network is down" error for the interface and stays idle.
