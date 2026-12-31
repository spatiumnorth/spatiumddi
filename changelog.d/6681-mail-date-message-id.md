### Fixed

- **Alert and audit mails now carry `Date` and `Message-ID` headers** ([#6681](https://github.com/spatiumnorth/spatiumddi/issues/6681)). Some providers, Gmail among them, refuse mail without a valid Message-ID while the target still said "delivered". The Message-ID uses the sender address's domain.
