### Fixed

- A backup made with "exclude secrets" reads the database dump one row at a time. It no longer needs several times the dump's size in memory, which could end the API container on a large install. A text holding a line or paragraph separator, or another rare control character, no longer splits its row, so such an archive restores. If the step meets a row it cannot read, no archive is made and the message names the table.
