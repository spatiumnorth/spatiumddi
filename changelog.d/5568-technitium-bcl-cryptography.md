### Security

- The Technitium DNS image no longer ships the vulnerable Microsoft.Bcl.Cryptography 10.0.2 (CVE-2026-128145, HIGH) that Technitium 15.6.2 bundles. The build now replaces it with the fixed 10.0.16 from nuget.org, checked against a pinned sha512, and records the new version in Technitium's dependency manifest. (#5568)
