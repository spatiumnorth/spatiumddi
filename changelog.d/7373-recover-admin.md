### Fixed

- **When no superadmin can sign in, one command brings an account back
  (#7373, #7190).** `python -m app.core.recover_admin` in the api container
  sets a new password, enables the account, makes it superadmin, lifts the
  lockout, removes the second factor and ends its sessions, or creates the
  account. It replaces the documented snippet, which only changed the password
  of a user named `admin` and failed in a terminal on Docker Compose. The docs
  show it for Docker Compose, Kubernetes and the appliance.
