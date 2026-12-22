### Changed

- The Kubernetes guide has an "Upgrading to 1.1.0 on Helm" section: the chart's new api / worker / frontend PodDisruptionBudgets can carry the same names as ones an operator made by hand (delete those, or set `<component>.podDisruptionBudget.enabled: false`), and the first rollout to 1.1.0 still stops each old DNS agent at once, since the `preStop` arrives with the new pod spec (hold the agent StatefulSets with a `partition` and release them one at a time) (#5945).
