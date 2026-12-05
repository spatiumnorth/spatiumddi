### Fixed

- A subnet's auto reverse zone now follows its forward zone's view when the subnet inherits that zone (#5145), is no longer made inside a wider reverse zone its DNS group already holds, such as a /16 or a forwarder, secondary or stub (#5146), and moves with its forward zone when Edit Zone changes that zone's view (#5147).
