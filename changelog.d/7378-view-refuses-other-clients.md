### Fixed

- **A DNS view change that leaves other clients refused now asks first.** The first view, made for one network, was saved without saying that every other client gets REFUSED. Creating, editing or deleting a view, or editing an ACL a view uses, answers 409 unless the request sets `acknowledge_refused_clients`. ([#7378](https://github.com/spatiumnorth/spatiumddi/issues/7378))
