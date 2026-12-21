### Fixed

- DNS server group "Export All" no longer drops zones that exist in more than one view: view-scoped zones are written as `<view name>/<zone>.zone` in the zip, so every split-horizon copy survives (#5663).
