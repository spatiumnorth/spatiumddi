### Fixed

- **The console of an install made with the plain Kubernetes manifests reaches the API again (#6664).** `k8s/base/frontend.yaml` did not name the API for the frontend, whose nginx cannot resolve the image's short default in a cluster, so the console stayed on "SpatiumDDI is initialising" and every request was a 502. The manifest now sets the full name. An install that has the fault is mended with `kubectl -n spatiumddi set env deployment/frontend API_UPSTREAM_HOST=api.spatiumddi.svc.cluster.local`. The Helm chart was not affected.
