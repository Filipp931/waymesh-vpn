package com.waymesh.vpn

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.SecureRandom
import java.util.Base64

@RunWith(AndroidJUnit4::class)
class NativeSmokeTest {
    private fun synthetic(method: Profile.Method? = null): ByteArray {
        val secret = ByteArray(method?.keyBytes ?: 32).also { SecureRandom().nextBytes(it) }
        val key = Base64.getEncoder().encodeToString(secret)
        val version = if (method == null) "v1" else "v2"
        val field = method?.let { ""","method":"${it.wire}"""" } ?: ""
        return """{"format":"waymesh-client/$version","server":"192.0.2.9","port":2048,"key":"$key"$field}""".toByteArray()
    }

    @Test fun nativeBoundaryWithoutNetwork() {
        assertEquals(0, NativeBridge.status())
        assertEquals(-1, NativeBridge.start(-1, byteArrayOf()))
        // The native side validates the profile and fails before opening any socket.
        assertEquals(-2, NativeBridge.start(-1, synthetic()))
        NativeBridge.stop()
        assertEquals(0, NativeBridge.status())
    }

    @Test fun encryptedStorageRoundTripAndTamperDetection() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val store = ProfileStore(context)
        check(!store.exists()) // Only run on a clean emulator.
        val profile = synthetic()
        try {
            for (method in Profile.Method.entries) {
                val explicit = synthetic(method)
                store.save(explicit)
                ProfileStore(context).withProfile {
                    assertTrue(it.contentEquals(explicit))
                    assertEquals(method, Profile.endpoint(it).method)
                    assertEquals(-2, NativeBridge.start(-1, it))
                }
            }
            assertEquals("192.0.2.9:2048", store.save(profile))
            val path = File(context.noBackupFilesDir, "profile.enc")
            val encrypted = path.readBytes()
            assertFalse(encrypted.contentEquals(profile))
            assertTrue(store.withProfile { it.contentEquals(profile) })
            store.save(profile)
            assertFalse(path.readBytes().contentEquals(encrypted))
            encrypted[0] = encrypted[0].inc()
            path.writeBytes(encrypted)
            assertTrue(runCatching { store.withProfile { true } }.isFailure)
        } finally {
            store.forget()
        }
        assertFalse(store.exists())
    }
}
