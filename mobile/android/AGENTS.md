# Android client

- Keep the Android VPN service and matching Rust JNI entry points in sync.
- Only encrypted profiles belong in private storage. Never log keys, traffic, profile data or URIs.
- Update English and Russian copy together. Mark a session online only after the native probe.
- Run the Android workflow with synthetic inputs. Never authorize a VPN, contact a relay or use production signing keys in CI.
