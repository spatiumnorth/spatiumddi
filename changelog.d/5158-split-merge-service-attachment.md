### Fixed

- IPAM Split and Merge no longer leave a network service pointing at the deleted subnet: the service attachment moves onto every child (split) or the merged subnet (merge), and both previews now say so (#5158).
