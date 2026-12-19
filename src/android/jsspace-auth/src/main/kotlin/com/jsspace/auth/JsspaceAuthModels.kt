package com.jsspace.auth

import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/** 登录器配置。baseUrl 指向站点根地址。 */
data class JsspaceAuthConfig(
    val baseUrl: String,
    val clientId: String = "jsspace.android",
    val deviceName: String = defaultDeviceName(),
    val platform: String = "android",
    val redirectUri: String = "jsspace://auth",
    val timeoutSeconds: Int = 30,
    val pollIntervalMillis: Long = 2000L
) {
    companion object {
        private fun defaultDeviceName(): String {
            val model = Build.MODEL ?: "Android"
            return if (model.length <= 64) model else model.substring(0, 64)
        }
    }
}

/** 账号信息。 */
data class JsspaceUser(
    val id: String,
    val userName: String,
    val displayName: String,
    val roles: List<String>,
    val isOwner: Boolean,
    val disabled: Boolean
)

/** 令牌对，含本地绝对过期时间。 */
data class JsspaceTokens(
    val accessToken: String,
    val refreshToken: String,
    val expiresAtMillis: Long,
    val refreshExpiresAtMillis: Long,
    val user: JsspaceUser? = null
) {
    fun isAccessExpired(now: Long = System.currentTimeMillis()): Boolean = expiresAtMillis <= now

    fun isRefreshExpired(now: Long = System.currentTimeMillis()): Boolean = refreshExpiresAtMillis <= now
}

/** 可预期的登录失败，带服务端错误码。 */
class JsspaceAuthException(
    val code: String,
    message: String,
    val statusCode: Int = 0,
    cause: Throwable? = null
) : Exception(message, cause) {

    val isCanceled: Boolean get() = code == "access_denied"
    val isExpired: Boolean get() = code == "invalid_grant" || code == "expired"
}

/** 一次浏览器授权登录需要的参数，state 用于校验回调来源。 */
data class BrowserLoginRequest(
    val authorizeUrl: String,
    val state: String,
    val codeVerifier: String,
    val redirectUri: String
)

/** 扫码登录会话。 */
data class QrLoginSession(
    val id: String,
    val secret: String,
    val scanUrl: String,
    val expiresAtMillis: Long
)

internal object JsspaceJson {
    fun string(json: JSONObject, name: String): String = json.optString(name, "")

    fun int(json: JSONObject, name: String, fallback: Int): Int {
        val value = json.optInt(name, fallback)
        return if (value > 0) value else fallback
    }

    fun user(json: JSONObject?): JsspaceUser? {
        if (json == null) return null
        val roles = mutableListOf<String>()
        val array: JSONArray? = json.optJSONArray("roles")
        if (array != null) {
            for (index in 0 until array.length()) {
                roles.add(array.optString(index, ""))
            }
        }
        return JsspaceUser(
            id = string(json, "id"),
            userName = string(json, "userName"),
            displayName = string(json, "displayName"),
            roles = roles,
            isOwner = json.optBoolean("isOwner", false),
            disabled = json.optBoolean("disabled", false)
        )
    }

    fun tokens(json: JSONObject, now: Long = System.currentTimeMillis()): JsspaceTokens {
        val access = string(json, "accessToken")
        val refresh = string(json, "refreshToken")
        if (access.isEmpty() || refresh.isEmpty()) {
            throw JsspaceAuthException("protocol", "服务端没有返回完整的令牌")
        }
        val expiresIn = int(json, "expiresIn", 7200)
        val refreshExpiresIn = int(json, "refreshExpiresIn", 2592000)
        return JsspaceTokens(
            accessToken = access,
            refreshToken = refresh,
            expiresAtMillis = now + expiresIn * 1000L,
            refreshExpiresAtMillis = now + refreshExpiresIn * 1000L,
            user = user(json.optJSONObject("user"))
        )
    }

    fun toJson(tokens: JsspaceTokens): JSONObject {
        val json = JSONObject()
        json.put("accessToken", tokens.accessToken)
        json.put("refreshToken", tokens.refreshToken)
        json.put("expiresAtMillis", tokens.expiresAtMillis)
        json.put("refreshExpiresAtMillis", tokens.refreshExpiresAtMillis)
        tokens.user?.let { user ->
            val node = JSONObject()
            node.put("id", user.id)
            node.put("userName", user.userName)
            node.put("displayName", user.displayName)
            node.put("roles", JSONArray(user.roles))
            node.put("isOwner", user.isOwner)
            node.put("disabled", user.disabled)
            json.put("user", node)
        }
        return json
    }

    fun fromJson(text: String): JsspaceTokens {
        val json = JSONObject(text)
        return JsspaceTokens(
            accessToken = string(json, "accessToken"),
            refreshToken = string(json, "refreshToken"),
            expiresAtMillis = json.optLong("expiresAtMillis", 0L),
            refreshExpiresAtMillis = json.optLong("refreshExpiresAtMillis", 0L),
            user = user(json.optJSONObject("user"))
        )
    }

    fun randomUrlSafe(bytes: Int = 32): String {
        val data = ByteArray(bytes)
        java.security.SecureRandom().nextBytes(data)
        return android.util.Base64.encodeToString(
            data,
            android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
        )
    }

    fun newState(): String = UUID.randomUUID().toString().replace("-", "")
}
