### Fixed

- **A failed approval is logged as a failure, and request audit summaries are plain text** ([#6504](https://github.com/spatiumnorth/spatiumddi/issues/6504)). The row had result "success", so the Result filter, log forwarding and the digest missed it; it now has result "error" and the reason. The Markdown marks no longer show in the Audit Log. Rows already written stay as they are.
