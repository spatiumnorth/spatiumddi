### Fixed

- **DNS Blocklists sweep interval field was named after the master
  switch (#5397).** The switch row's label pointed at the interval
  input, so assistive tech announced the field with the switch's
  words. Each control is now labelled by its own text.
  The Copilot provider form's system-prompt override had the same
  shape: its label wrapped the "Reset to default" button, so the
  textarea's name included the button's words.
