### Fixed

- **BIND9 import: a zone no longer takes another zone's file of the same name** ([#6669](https://github.com/spatiumnorth/spatiumddi/issues/6669)). When a zone file is not at the path named.conf gives, the file whose path fits best is used and the preview names it; if none fits clearly, the preview says so and no records are taken.
