### Changed

- The TLS certificate store is now a top-level **Certificates** page in the left menu (Administration → Identity, next to Auth Providers), the same on Docker Compose, Kubernetes and the appliance. The DNS server group's certificate picker links to it, Appliance → Fleet keeps a Web UI certificate card, and the old Fleet link redirects.
- Messages that pointed at the old place now name Administration → Certificates: the refusal when DoT / DoH / DoQ is enabled without a certificate, the Let's Encrypt expiry alert, the Certificates (ACME) feature description and the copilot's certificate tool. Opening the page without read access to the store says so instead of showing an empty list.
