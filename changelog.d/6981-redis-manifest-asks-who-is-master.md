### Fixed

- **The Redis manifest without Helm no longer makes a second master
  after a failover (`k8s/ha/redis-sentinel.yaml`, #6981).** Its pod
  `redis-0` started as the master every time, also when the Sentinels
  had made another pod the master since. When it came back there were
  two for ten seconds and more, and background jobs that were sent to
  it were lost. When the pod of another master was replaced while the
  Sentinels could not choose for more than a minute, Redis had no
  master until somebody mended it by hand. Now each pod asks the
  Sentinels before it starts, with the start script of the Helm chart.
  To get this, apply the file over the old one: the pods are replaced
  one after the other, in about a minute and a half, and keep their
  data (`k8s/README.md`). The first start of a new set takes about two
  and a half minutes now. The appliance and the Helm chart do not use
  this file.
