### Fixed

- **Audit forwarding shows values as written in chat cards.** Names and
  other values in Slack, Teams and Discord messages were read as markup
  by the chat client. They are now escaped for each format. Generic
  webhook, syslog and mail deliveries are unchanged.
