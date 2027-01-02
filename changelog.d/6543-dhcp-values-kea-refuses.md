### Fixed

- A single value that made Kea refuse its whole configuration is now refused when you save it: an unnamed client class, unbalanced parentheses or a double quote in a class test, a lease cache threshold of 1, and a boot file name over 127 bytes. Stored ones are left out, and names or option values in any script are written to Kea as UTF-8 (#6543).
