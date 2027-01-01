### Fixed

- **A very long name no longer keeps an entry out of the audit log.**
  A refused sign-in, a refused step-up, or a refused role, group or user
  create whose name was longer than its audit column held was answered
  as usual or with "A supplied value cannot be stored as sent", and left
  no row. Every text column of an audit row is now shortened to fit, with
  line breaks and control characters replaced by spaces. Rows already
  stored are not changed. The path of a refused agent request is also
  reduced to path characters and 200 of them.
- **A name with a NUL or half a surrogate pair is refused like any other
  (#7469).** At the sign-in it answered 422 or 500, and a refused role,
  group or user create with such a name answered 422. None of them left
  an audit row.
