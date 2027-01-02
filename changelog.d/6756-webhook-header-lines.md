### Fixed

- **A webhook header line that is no header is refused and not left out
  (#6756).** A line without a colon in the box "Custom headers" was left
  out without a word: a new webhook was saved without that header, and in
  Edit the other lines replaced all the stored headers. When a name was
  there twice, only the last line counted. A name with a sign that no
  header can have, such as `X(Env)`, was saved, and every delivery failed.
  One that begins with `X-SpatiumDDI-` was saved and never sent. Now the
  dialog names the line, and nothing is saved until it is right.
