### Fixed

- Demoting both non-seed members of a three-member control plane at once no longer risks the control plane losing etcd quorum for about 90 seconds. When the two members' etcd removals collided and one was dropped, the leaving node stopped k3s while its etcd member still voted; it now proposes the removal again, for up to 60 seconds with k3s still running, and only then stops k3s and lets the survivor confirm. (#5594)
