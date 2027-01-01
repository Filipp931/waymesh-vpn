package com.waymesh.vpn

import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal class ProfileStore(private val context: Context) {
    private val file = AtomicFile(File(context.noBackupFilesDir, "profile.enc"))
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }
    // The local encryption key is independent of the imported profile version.
    private val alias = "waymesh.profile.v1"

    fun exists() = file.baseFile.exists()

    fun forget() {
        store.deleteEntry(alias)
        file.delete()
        check(!exists())
    }

    private fun key(): SecretKey? = store.getKey(alias, null) as SecretKey?

    private fun generate(): SecretKey {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return generator.generateKey()
    }

    fun importFile(uri: Uri): String {
        require(uri.scheme == ContentResolver.SCHEME_CONTENT)
        val resolver = context.contentResolver
        val name = resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
            ?.use { cursor -> if (cursor.moveToFirst()) cursor.getString(0) else null }
        require(name != null && name.endsWith(".waymesh", ignoreCase = true))
        val bytes = checkNotNull(resolver.openInputStream(uri)).use(Profile::read)
        try {
            return save(bytes)
        } finally {
            bytes.fill(0)
        }
    }

    fun save(bytes: ByteArray): String {
        val endpoint = Profile.endpoint(bytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key() ?: generate())
        val iv = cipher.iv
        require(iv.size == 12)
        val encrypted = cipher.doFinal(bytes)
        val stream = file.startWrite()
        try {
            stream.write(iv)
            stream.write(encrypted)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
        check(file.readFully().contentEquals(iv + encrypted))
        return endpoint.address
    }

    fun <T> withProfile(block: (ByteArray) -> T): T {
        require(file.baseFile.length() in 29L..(Profile.LIMIT + 28L))
        val bytes = file.readFully()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, checkNotNull(key()), GCMParameterSpec(128, bytes, 0, 12))
        val plain = cipher.doFinal(bytes, 12, bytes.size - 12)
        try {
            return block(plain)
        } finally {
            plain.fill(0)
        }
    }
}
