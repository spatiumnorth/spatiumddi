### Fixed

- **A compliance change alert rule could miss a change** ([#6409](https://github.com/spatiumnorth/spatiumddi/issues/6409)): an audit entry saved late, or with an earlier time than one already read (nodes whose clocks differ), was never alerted, nor were changes sharing one timestamp past the 1,000 read per pass. A rule that matched nothing also searched an ever longer stretch of the audit log each minute. The rule now reads the audit log in the order it was written.
