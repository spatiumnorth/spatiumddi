### Fixed

- **`spatium-pair` says what the control plane answered** (#6825). It ended with "done" and "claimed by the supervisor" also when the code was refused or never used. It now waits up to a minute for the answer and says whether the code was accepted, refused, or not used because the appliance still has its earlier identity.
- **`spatium-pair` takes a pairing code as Fleet shows and copies it**, `1234-5678` (#6826).
- **A restart no longer brings the installer's control plane URL back into the pairing wizard** (#6827). `spatium-pair` now also saves the new URL and code where the appliance's settings are read from at every boot. The URL is checked by the same rule as in the installer, and a plain `http://` one is asked about first.
