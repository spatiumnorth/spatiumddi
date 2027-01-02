### Fixed

- **A date typed without its time or year is no longer saved as no date** (#6918). The dialog now says which box is unfinished and stays open, instead of saving it as blank, which left a hold without an end or, in Bulk edit, removed the end from every ticked address. Number boxes holding something like `12-` are refused the same way.
