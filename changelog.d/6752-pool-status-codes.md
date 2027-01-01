### Fixed

- **DNS pool "Expected status codes" takes ranges and classes** (#6752). `200-299` was stored as 200 alone and `2xx, 404` as 404 alone, which took healthy members out of DNS. Both are now stored as all of their codes, and an entry that cannot be read is refused with a message before anything is saved. A pool saved before this keeps the short list: open it and enter the codes again.
