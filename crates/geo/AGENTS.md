# GeoRU

- Keep lookup independent of networking and disk. Route selection and user consent belong to callers.
- Only the desktop updater may publish a cache. Require both fixed HTTPS origins, validate the entire release and keep expiry tied to publication.
- Use synthetic releases and isolated loopback TLS in tests. Never ship cached addresses, keys or downloaded datasets.
