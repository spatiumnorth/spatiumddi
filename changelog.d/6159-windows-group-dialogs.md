### Fixed

- The DNS dialogs no longer offer a Windows DNS group what it cannot do: DNSSEC (Add Zone checkbox, Sign zone button), secondary, stub and forward zones on a server with WinRM credentials, and the rndc / REST API port and key on Add Server. The API (and the Copilot's zone create) refuses the zone types, the API refuses the port and key with 422, and the Add Server help says that with credentials records are written with PowerShell (#6159).
