### Fixed

- **An import or other previewed change is offered only while the settings are
  the ones the preview was made with (#6913).** In the DNS and DHCP
  configuration imports, a target server group, view, IP space or block picked
  after the preview left the old preview on screen with Commit import on, so an
  Overwrite could delete a zone or a scope that no preview had shown. The same
  held for the conflict strategy and IP space of Import subnets and Import IP
  addresses, Overwrite in the DICOM AE import, and the default community of
  Import Network Devices. Changing a setting now drops the preview and its
  per-row choices; preview again. A preview that answers after a change is no
  longer shown, also in the NetBox import, Split, Merge and Resize, the bulk
  allocate forms, the zone file and spreadsheet imports, Apply template,
  Populate from DNS, the cutover TTL pre-flight, the new network block preview,
  the certificate domain check and the restore manifest.
