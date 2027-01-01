### Fixed

- **Taking the only server out of a DNS or DHCP server group now asks first.** Moving or disabling it, or changing the appliance's role or group on the Fleet tab, stopped the group's zones or scopes without a word. The API answers 409 unless the request sets `acknowledge_service_loss`. Scripts that do this on purpose must send it. ([#7379](https://github.com/spatiumnorth/spatiumddi/issues/7379))
