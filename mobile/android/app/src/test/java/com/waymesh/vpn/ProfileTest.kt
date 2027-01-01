package com.waymesh.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.util.Base64

class ProfileTest {
    private fun encodedKey(size: Int) = Base64.getEncoder().encodeToString(ByteArray(size) { it.toByte() })
    private val key = encodedKey(32)
    private val json = """{"server":"192.0.2.9","port":1024,"key":"$key","format":"waymesh-client/v1"}"""

    private fun reject(value: String) {
        assertThrows(Exception::class.java) { Profile.endpoint(value.toByteArray()) }
    }

    @Test fun canonicalInput() {
        val endpoint = Profile.endpoint(json.padEnd(4096).toByteArray())
        assertEquals("192.0.2.9:1024", endpoint.address)
        assertEquals(Profile.Method.AES256, endpoint.method)
        assertEquals("192.0.2.9:65535", Profile.endpoint(json.replace("1024", "65535").toByteArray()).address)
        reject(json.replace(key, encodedKey(16)))
        reject(json.replace(key, Base64.getEncoder().encodeToString(ByteArray(32))))
    }

    @Test fun explicitMethodAndKeyMustMatch() {
        for ((wire, size) in listOf(
            "2022-blake3-aes-128-gcm" to 16,
            "2022-blake3-aes-256-gcm" to 32,
            "2022-blake3-chacha20-poly1305" to 32
        )) {
            val secret = encodedKey(size)
            val v2 = json.replace(key, secret).replace("v1", "v2").replace("}", ""","method":"$wire"}""")
            val endpoint = Profile.endpoint(v2.toByteArray())
            assertEquals("192.0.2.9:1024", endpoint.address)
            assertEquals(wire, endpoint.method.wire)
            listOf(
                v2.replace("v2", "v1"), v2.replace("v2", "v3"),
                v2.replace(wire, wire.uppercase()), v2.replace(wire, "aes-256-gcm"),
                v2.replace("\"$wire\"", "null"), v2.replace("}", ""","method":"$wire"}"""),
                v2.replace("}", ""","extra":"unknown"}"""),
                v2.replace(secret, encodedKey(if (size == 16) 32 else 16)),
                v2.replace(secret, Base64.getEncoder().encodeToString(ByteArray(size))),
                v2.replace(secret, secret.trimEnd('='))
            ).forEach(::reject)
        }
    }

    @Test fun strictDocument() {
        listOf("", "{}", json + "null", json + json, "\uFEFF$json", json.padEnd(4097),
            json.replace("v1", "v2"), json.replace("}", ""","new":0}"""),
            json.replace("}", ""","port":1024}"""), json.replace("}", ""","p\u006frt":4096}"""),
            json.replace("\"port\":1024,", ""), json.replace("\"key\"", "'key'"),
            json.replace("1024", "/*x*/1024"), json.replace("}", ",}")
        ).forEach(::reject)
        assertThrows(Exception::class.java) { Profile.endpoint(json.toByteArray() + 0xff.toByte()) }
    }

    @Test fun endpointBoundaries() {
        for (port in listOf("0", "-1", "1023", "65536", "1e4", "1024.0", "01024", "null", "\"1024\"")) {
            reject(json.replace("1024", port))
        }
        for (host in listOf("example.test", "127.0.0.1", "0.1.2.3", "224.1.2.3", "255.255.255.255",
            "192.00.2.9", "192.0.2.256", "192.2.9", "::1", "192.0.2.9 ", "192.0.2.+9")) {
            reject(json.replace("192.0.2.9", host))
        }
    }

    @Test fun canonicalKeyOnly() {
        for (bad in listOf(key.trimEnd('='), key.dropLast(2) + "B=", "_".repeat(43) + "=",
            "A".repeat(44), "A".repeat(42) + "==", "x:$key")) {
            reject(json.replace(key, bad))
        }
    }

    @Test fun boundedInput() {
        for (n in listOf(0, 4097, 8192)) {
            assertThrows(IllegalArgumentException::class.java) { Profile.read(ByteArrayInputStream(ByteArray(n))) }
        }
        val chunks = object : ByteArrayInputStream(json.toByteArray()) {
            override fun read(b: ByteArray, off: Int, len: Int) = super.read(b, off, minOf(len, 3))
        }
        assertEquals(json, Profile.read(chunks).decodeToString())
    }
}
