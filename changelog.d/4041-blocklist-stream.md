### Changed

- A DNS record change in a server group with block lists no longer waits for the lists to be rendered again: their entries are rendered once and reused by every server until a list changes. With DNS agents of this release the change also no longer makes each server download the whole of the lists again; the agent keeps them and fetches only a list that changed. Older agents get the same bundles as before, only sooner (#4041).
