### Fixed

- The appliance supervisor now re-reads its rotated service-account token. It read the token once at start, so after the kubelet rotated the projected file every Kubernetes API call returned 401 until the supervisor pod restarted. The token is re-read at least every 60 seconds, and a 401 triggers one immediate re-read and a single retry (#5587).
