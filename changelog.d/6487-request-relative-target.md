### Fixed

- **A DNS record request says where a target without its final dot will point** ([#6487](https://github.com/spatiumnorth/spatiumddi/issues/6487)). A CNAME to `web.example.net` pointed to `web.example.net.<zone>` with no word to anyone. The request form now says it while the value is typed, as the DNS page does, and the approver's text names the full result.
