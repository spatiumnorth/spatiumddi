### Fixed

- **An error after a failed database write is in Diagnostics again** ([#7556](https://github.com/spatiumnorth/spatiumddi/issues/7556)). The request answered 500, but the handler that should have recorded it stopped with a `RecursionError`: Diagnostics > Errors had no entry and the API log no `unhandled_exception` line.
