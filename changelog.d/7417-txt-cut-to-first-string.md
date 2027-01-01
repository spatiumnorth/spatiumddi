### Fixed

- Windows DNS: a TXT record of several strings can be changed to exactly its first one. The change was refused as a damaged copy, and Sync with Servers then wrote the old text back over it. A change that an earlier attempt could not deliver is sent by the next sync. It is sent once: after that, or after a later change at the same name has arrived, a value put back on the Windows server is taken over as usual.
