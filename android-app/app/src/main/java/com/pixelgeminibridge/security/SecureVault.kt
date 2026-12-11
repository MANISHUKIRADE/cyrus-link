package com.pixelgeminibridge.security

import android.content.Context
import android.os.Build
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import com.pixelgeminibridge.crypto.DeviceIdentity

data class PairedLaptop(
    val laptopId: String,
    val laptopName: String,
    val laptopEd25519PubB64: String,
    val localUrl: String,
    val relayUrl: String,
    val sas: String,
    val tlsCertSha256: String = ""
)

/**
 * Hardware-backed Android Keystore storage for the Pixel's Ed25519 identity
 * and pinned laptop Ed25519 public key.
 */
class SecureVault(context: Context) {
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()

    private val prefs = EncryptedSharedPreferences.create(
        context,
        "pgb_secure_vault_v1",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun loadOrCreateIdentity(): DeviceIdentity {
        val priv = prefs.getString("id_priv", null)
        val pub = prefs.getString("id_pub", null)
        val name = prefs.getString("id_name", null) ?: Build.MODEL
        if (priv != null && pub != null) {
            return DeviceIdentity.fromEncoded(name, priv, pub)
        }
        val created = DeviceIdentity.generate(name)
        prefs.edit()
            .putString("id_priv", created.privatePkcs8B64)
            .putString("id_pub", created.publicB64)
            .putString("id_name", created.name)
            .apply()
        return created
    }

    fun savePairedLaptop(laptop: PairedLaptop) {
        prefs.edit()
            .putString("laptop_id", laptop.laptopId)
            .putString("laptop_name", laptop.laptopName)
            .putString("laptop_pub", laptop.laptopEd25519PubB64)
            .putString("local_url", laptop.localUrl)
            .putString("relay_url", laptop.relayUrl)
            .putString("sas", laptop.sas)
            .putString("tls_cert_sha256", laptop.tlsCertSha256)
            .apply()
    }

    fun loadPairedLaptop(): PairedLaptop? {
        val id = prefs.getString("laptop_id", null) ?: return null
        val pub = prefs.getString("laptop_pub", null) ?: return null
        return PairedLaptop(
            laptopId = id,
            laptopName = prefs.getString("laptop_name", "Linux Laptop") ?: "Linux Laptop",
            laptopEd25519PubB64 = pub,
            localUrl = prefs.getString("local_url", "") ?: "",
            relayUrl = prefs.getString("relay_url", "") ?: "",
            sas = prefs.getString("sas", "") ?: "",
            tlsCertSha256 = prefs.getString("tls_cert_sha256", "") ?: ""
        )
    }

    fun clearPairedLaptop() {
        prefs.edit()
            .remove("laptop_id")
            .remove("laptop_name")
            .remove("laptop_pub")
            .remove("local_url")
            .remove("relay_url")
            .remove("sas")
            .remove("tls_cert_sha256")
            .apply()
    }
}
