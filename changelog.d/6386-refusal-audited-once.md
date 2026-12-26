### Fixed

- **A refused secret reveal is recorded once in the audit log** (#6386). A
  non-superadmin refused the agent bootstrap keys, the SNMP community or an
  appliance kubeconfig, and a refused break-glass, left two rows: the refusal's
  own `forbidden` row and a second `denied` row on the endpoint. Only the first
  is written now. Rows already in the log stay as they are.
