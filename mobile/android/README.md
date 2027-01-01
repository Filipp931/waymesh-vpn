# Waymesh for Android

The Kotlin client uses [Android VpnService](https://developer.android.com/develop/connectivity/vpn)
and the [shared Rust core](../core/README.md). The GitHub Actions artifact
`waymesh-android-arm64-debug` contains an **ARM64 debug APK for Android 13+**,
SHA-256 checksums and dependency notices. Builds on main use a fresh, temporary
Android debug signing key per run. Android blocks in-place updates signed by
another key. Keep your original profile safe before switching builds. Removing
the app erases its local profile. No build step removes a previous installation.

1. Check the artifact's `SHA256SUMS`, then install the APK on a test device.
2. Import a local `.waymesh` file from a trusted administrator. Check the
   displayed address and channel. The [device profile](../core/README.md#device-profiles)
   selects AES-256-GCM for v1 or the explicit method for v2. The console's
   policy metadata cannot connect a device.
3. Choose **Connect**, review the routing prompt and grant Android VPN access.
   Allow notifications to see the disconnect action in the notification shade.
   **Connected** means the initial TCP and UDP checks succeeded. The app does
   not continuously verify reachability.
4. Choose **Disconnect** before replacing or removing the profile. The imported
   copy uses AES-GCM with an Android Keystore key in app-private storage
   excluded from backups. Removing the profile leaves the original file alone.

The VPN requests both default routes and MTU 1280. Only Waymesh itself is
excluded so its relay sockets can use the underlying network. The VPN DNS
resolver is 1.1.1.1. Rust forwards supported IPv4 TCP and UDP via your relay
and drops captured IPv6. Local network access can be interrupted. **No kill
switch or always-on mode.** Stopping the service, revoking consent or a terminal
tunnel failure releases VPN routes. Normal network access can resume.

## Build and verification

The [Android workflow](../../.github/workflows/android.yml) uses Linux x86_64,
Rust 1.96.0 with both Android targets, JDK 17, Gradle 8.11.1, SDK 35,
Build Tools 35.0.0 and NDK 28.2.13676358. From this directory in a matching
environment, set `ANDROID_HOME` to the SDK root and run

```sh
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/28.2.13676358"
bash build-native.sh
gradle -Pabi=arm64-v8a app:lintDebug app:testDebugUnitTest app:assembleDebug app:runtimeNotices
```

The APK is at `app/build/outputs/apk/debug/app-debug.apk`. CI checks the APK
signature, native payload and page alignment. On a clean x86_64 API 35 emulator
it runs `gradle -Pabi=x86_64 app:connectedDebugAndroidTest`. Tests exercise
JNI with an invalid descriptor and check encrypted storage with synthetic
profiles for each method. They never authorize a VPN or connect to a relay.
Real device routing, background survival and handover require separate testing.

The foreground service starts only after VPN preparation. Android lists VPNs
as eligible for [systemExempted](https://developer.android.com/develop/background-work/services/fgs/service-types#system-exempted).
The manifest limits the lint exception to this service because the detector
checks for alarm permissions that Waymesh does not use.
