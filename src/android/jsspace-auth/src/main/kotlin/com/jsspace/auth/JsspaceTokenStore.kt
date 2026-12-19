package com.jsspace.auth

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/** 令牌存储抽象：桌面/移动都由业务方决定怎么落盘。 */
interface JsspaceTokenStore {
    fun load(): JsspaceTokens?
    fun save(tokens: JsspaceTokens)
    fun clear()
}

/** 进程内存储，适合测试或临时登录。 */
class MemoryTokenStore : JsspaceTokenStore {
    @Volatile
    private var tokens: JsspaceTokens? = null

    override fun load(): JsspaceTokens? = tokens

    override fun save(tokens: JsspaceTokens) {
        this.tokens = tokens
    }

    override fun clear() {
        tokens = null
    }
}

/**
 * 用 Android Keystore 加密的 SharedPreferences 保存令牌，卸载应用或清除数据后自动失效。
 */
class EncryptedTokenStore(context: Context) : JsspaceTokenStore {

    private val prefs: SharedPreferences

    init {
        val masterKey = MasterKey.Builder(context.applicationContext)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
        prefs = EncryptedSharedPreferences.create(
            context.applicationContext,
            "jsspace_auth",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override fun load(): JsspaceTokens? {
        val raw = prefs.getString(KEY_TOKENS, null) ?: return null
        return runCatching { JsspaceJson.fromJson(raw) }.getOrNull()
    }

    override fun save(tokens: JsspaceTokens) {
        prefs.edit().putString(KEY_TOKENS, JsspaceJson.toJson(tokens).toString()).apply()
    }

    override fun clear() {
        prefs.edit().remove(KEY_TOKENS).apply()
    }

    private companion object {
        const val KEY_TOKENS = "tokens"
    }
}
