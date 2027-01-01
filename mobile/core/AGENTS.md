# Native tunnel core

- Use the independent Cargo workspace here and Rust 1.96. Keep the C header, JNI exports and native apps in sync.
- Only the configured IPv4 relay can receive network traffic. Keep packet queues and flow counts bounded. Never log profiles, traffic or keys.
- Use synthetic data and a network-isolated Linux container for tests. Keep platform routing and profile storage in the native apps.
- Keep v1 fixed to AES-256-GCM. Require an explicit v2 method and exercise both TCP and UDP through the C boundary for every supported method.
