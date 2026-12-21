### Fixed

- IPAM: Import subnets keeps each subnet's status and domain name from the file, on create and on overwrite, and shows them in the preview; an unknown status is refused per row. A file without those columns keeps today's defaults (#5832).
