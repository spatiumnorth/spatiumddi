### Fixed

- **Move zone says when a TSIG key of the same name has another secret, and can copy the keys along** (#7392): the move now needs an acknowledgement (`tsig_key_differs`) when the target group's key differs in secret or algorithm, because its clients would be refused. Missing keys can be copied into the target group with the move. Keys used through a named access list are compared too. API callers moving a zone onto such a key must now send the acknowledgement.
