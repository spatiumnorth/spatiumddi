### Fixed

- **A subnet scan in Tools → Nmap now reports how many addresses it
  probed and how many are down** (#6352). "Hosts probed" and "Down"
  counted only the hosts nmap listed, so a /24 with 3 answering hosts read
  "Hosts probed: 3, Down: 0". The panel now shows nmap's own counts. A
  scan that did not complete says what its counts cover, or that they are
  not known, and a scan stored before this shows only how many answered.
  The Quick preset's hint now says top 1000 ports, which is what it runs.
