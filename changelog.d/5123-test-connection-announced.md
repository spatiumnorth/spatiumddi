### Fixed

- A failed or refused Test Connection in the integration, DHCP/DNS server, AI provider and auth provider dialogs, and on the integration list rows, is now announced to screen readers (`role="alert"`; a passing test is a polite `role="status"`). The form-error guard now also catches a Test result line whose red class is built in an expression (#5123).
