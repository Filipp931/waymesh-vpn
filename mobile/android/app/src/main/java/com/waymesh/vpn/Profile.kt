package com.waymesh.vpn

import com.google.gson.Strictness
import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.InputStream
import java.io.StringReader
import java.util.Base64

internal object Profile {
    const val LIMIT = 4096

    enum class Method(val wire: String, val keyBytes: Int, val label: String) {
        AES256("2022-blake3-aes-256-gcm", 32, "AES-256-GCM"),
        AES128("2022-blake3-aes-128-gcm", 16, "AES-128-GCM"),
        CHACHA20("2022-blake3-chacha20-poly1305", 32, "ChaCha20-Poly1305")
    }

    class Endpoint(val address: String, val method: Method)

    fun read(input: InputStream): ByteArray {
        val buffer = ByteArray(LIMIT + 1)
        try {
            var size = 0
            while (size <= LIMIT) {
                val n = input.read(buffer, size, buffer.size - size)
                if (n == -1) break
                require(n > 0)
                size += n
            }
            require(size in 1..LIMIT)
            return buffer.copyOf(size)
        } finally {
            buffer.fill(0)
        }
    }

    // Only the display endpoint escapes validation. Pass the original bytes to Rust.
    fun endpoint(bytes: ByteArray): Endpoint {
        require(bytes.size in 1..LIMIT)
        val json = bytes.decodeToString(throwOnInvalidSequence = true)
        require(!json.startsWith('\uFEFF'))
        JsonReader(StringReader(json)).use { reader ->
            reader.strictness = Strictness.STRICT
            val seen = mutableSetOf<String>()
            var format = ""
            var server = ""
            var port = 0
            var method: Method? = null
            var keyBytes = 0
            reader.beginObject()
            while (reader.hasNext()) {
                val name = reader.nextName()
                require(seen.add(name))
                val type = if (name == "port") JsonToken.NUMBER else JsonToken.STRING
                require(reader.peek() == type)
                val value = reader.nextString()
                when (name) {
                    "format" -> format = value
                    "method" -> method = Method.entries.single { it.wire == value }
                    "server" -> {
                        val parts = value.split('.')
                        require(parts.size == 4 && parts.all {
                            val octet = it.toIntOrNull()
                            octet != null && octet in 0..255 && octet.toString() == it
                        })
                        require(parts.first().toInt() in 1..223 && parts.first() != "127")
                        server = value
                    }
                    "port" -> {
                        port = value.toIntOrNull() ?: 0
                        require(port in 1024..65535 && port.toString() == value)
                    }
                    "key" -> {
                        val key = Base64.getDecoder().decode(value)
                        try {
                            require(key.any { it != 0.toByte() } && Base64.getEncoder().encodeToString(key) == value)
                            keyBytes = key.size
                        } finally {
                            key.fill(0)
                        }
                    }
                    else -> throw IllegalArgumentException()
                }
            }
            reader.endObject()
            require(reader.peek() == JsonToken.END_DOCUMENT)
            val selected = when (format) {
                "waymesh-client/v1" -> {
                    require(seen.size == 4 && method == null)
                    Method.AES256
                }
                "waymesh-client/v2" -> {
                    require(seen.size == 5)
                    requireNotNull(method)
                }
                else -> throw IllegalArgumentException()
            }
            require(keyBytes == selected.keyBytes)
            return Endpoint("$server:$port", selected)
        }
    }
}
