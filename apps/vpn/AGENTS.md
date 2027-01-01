# Console maintenance

- Keep the owner API on IPv4 loopback. The optional HTTPS proxy gets the guest router only. Test both listeners with real requests.
- The Windows double-click path uses the normal owner bootstrap and opens only the bound loopback origin. Test with an injected prompt and browser, temporary storage and ephemeral ports. Leave real browser profiles and Windows startup settings untouched.
- Never put credentials, invitation tokens, device labels or request bodies in logs. Keep invitations in URL fragments until the explicit POST exchange.
- Use the access crate for authorization and device proof validation. Use the same policy crate for previews and saves. Keep blocking database and password work off the async runtime.
- Treat every simulated measurement as local input. No operation here provisions tunnels or changes system routing.
- Run `cargo fmt -p vpn --check`, `cargo clippy -p vpn --all-targets --all-features -- -D warnings` and `cargo test -p vpn`. Keep tests isolated in temporary directories, using ephemeral ports and readiness signals.
