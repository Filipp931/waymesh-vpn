package com.waymesh.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.util.Base64

class ProfileTest {
    private val key = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() })
    private val json = """{"server":"192.0.2.9","port":1024,"key":"$key","format":"waymesh-client/v1"}"""

    private fun reject(value: String) {
        assertThrows(Exception::class.java) { Profile.endpoint(value.toByteArray()) }
    }

    @Test fun canonicalInput() {
        assertEquals("192.0.2.9:1024", Profile.endpoint(json.padEnd(4096).toByteArray()))
        assertEquals("192.0.2.9:65535", Profile.endpoint(json.replace("1024", "65535").toByteArray()))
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
