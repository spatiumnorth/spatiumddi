### Fixed

- **Packet captures need a grant that names them.** A wildcard read, such as the built-in Viewer role, no longer lists, opens, downloads, starts or deletes captures, over the API or through the Copilot. Superadmins and roles that hold `manage_packet_capture` (the built-in Network Editor) are unchanged. A custom role that relied on a wildcard resource type needs `manage_packet_capture` added.
