### Fixed

- **Add Provider: changing the type no longer keeps the first type's settings.** Once anything was typed, a change from RADIUS to TACACS+ kept port 1812 and the group attribute `Filter-Id` (LDAP handed on port 636). The new type now starts with its own values, plus what you typed into a setting both types have ([#6771](https://github.com/spatiumnorth/spatiumddi/issues/6771)).
