# Link

- Keep method and key validation shared by client, provisioner and relay.
  Preserve the two-field default JSON byte for byte for installation retries.
- Never print a key, serialized settings or Shadowsocks objects.
- Parse the full relay plan before use. Reject invalid or recursive routes,
  shared keys and non-public peers. Keep direct-only callers fail closed.
- Run the link and relay tests together in offline Docker. Probe only synthetic fixtures.
