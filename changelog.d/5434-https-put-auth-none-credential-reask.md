### Fixed

- Moving an HTTPS PUT backup destination to a new Receiver URL (or a weaker transport) with Authentication `none` no longer holds Save for a credential the API drops anyway; the dialog now skips the re-ask, as the API already does.
