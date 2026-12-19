package com.jsspace.auth

import android.net.Uri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * JSSpace 登录器 Android SDK。
 *
 * 支持两种登录：
 * 1. 浏览器授权（Custom Tabs + 自定义协议回调）：[createBrowserLogin] → [JsspaceBrowser.open] → 回调里调用 [handleCallback]；
 * 2. 扫码登录：[startQrLogin] → 把 scanUrl 画成二维码 → [awaitQrLogin]。
 * 手机客户端还可以用 [confirmQrLogin] 扫描别的设备的二维码，用自己的令牌确认那台设备登录；
 * 全程不依赖手机浏览器的登录态（浏览器 Cookie 不作为授权依据）。
 *
 * 令牌会自动保存到 [JsspaceTokenStore]，业务请求用 [accessToken] 取令牌即可（快过期时自动刷新）。
 */
class JsspaceAuthClient(
    private val config: JsspaceAuthConfig,
    private val store: JsspaceTokenStore = MemoryTokenStore()
) {
    private val baseUrl = config.baseUrl.trimEnd('/')
    private val refreshMutex = Mutex()

    init {
        require(baseUrl.startsWith("http://") || baseUrl.startsWith("https://")) {
            "baseUrl 必须是 http/https 绝对地址"
        }
        require(config.clientId.isNotBlank()) { "clientId 不能为空" }
    }

    // ---------- 浏览器授权 ----------

    /** 生成授权地址与 PKCE 参数，之后把 authorizeUrl 交给 Custom Tabs 打开。 */
    fun createBrowserLogin(): BrowserLoginRequest {
        val verifier = JsspaceJson.randomUrlSafe(32)
        val challenge = android.util.Base64.encodeToString(
            MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)),
            android.util.Base64.URL_SAFE or android.util.Base64.NO_WRAP or android.util.Base64.NO_PADDING
        )
        val state = JsspaceJson.newState()
        val authorizeUrl = Uri.parse("$baseUrl/auth/authorize").buildUpon()
            .appendQueryParameter("client_id", config.clientId)
            .appendQueryParameter("state", state)
            .appendQueryParameter("redirect_uri", config.redirectUri)
            .appendQueryParameter("code_challenge", challenge)
            .appendQueryParameter("code_challenge_method", "S256")
            .appendQueryParameter("device_name", config.deviceName)
            .appendQueryParameter("platform", config.platform)
            .build()
            .toString()
        return BrowserLoginRequest(authorizeUrl, state, verifier, config.redirectUri)
    }

    /**
     * 处理 jsspace://auth?ticket=...&state=... 回调，换取并保存令牌。
     * 一般放在处理 deep link 的 Activity 的 onNewIntent 里调用。
     */
    suspend fun handleCallback(callbackUrl: String, request: BrowserLoginRequest): JsspaceTokens {
        val uri = Uri.parse(callbackUrl)
        val state = uri.getQueryParameter("state").orEmpty()
        if (state != request.state) {
            throw JsspaceAuthException("invalid_state", "回调 state 不匹配，可能已过期或不是本机发起的登录")
        }
        val error = uri.getQueryParameter("error")
        if (!error.isNullOrEmpty()) {
            throw JsspaceAuthException(error, "用户取消或授权失败")
        }
        val ticket = uri.getQueryParameter("ticket")
        if (ticket.isNullOrEmpty()) {
            throw JsspaceAuthException("invalid_request", "回调缺少登录票据")
        }
        return exchangeTicket(ticket, request.codeVerifier)
    }

    // ---------- 扫码登录 ----------

    suspend fun startQrLogin(): QrLoginSession {
        val body = JSONObject()
            .put("clientId", config.clientId)
            .put("deviceName", config.deviceName)
            .put("platform", config.platform)
        val json = request("/api/auth/qr/create", "POST", body, null)
        val id = JsspaceJson.string(json, "id")
        val secret = JsspaceJson.string(json, "secret")
        val scanUrl = JsspaceJson.string(json, "scanUrl")
        if (id.isEmpty() || secret.isEmpty() || scanUrl.isEmpty()) {
            throw JsspaceAuthException("protocol", "服务端返回的扫码信息不完整")
        }
        return QrLoginSession(
            id = id,
            secret = secret,
            scanUrl = scanUrl,
            expiresAtMillis = System.currentTimeMillis() + JsspaceJson.int(json, "expiresIn", 180) * 1000L
        )
    }

    /** 轮询直到手机确认，返回并保存令牌。 */
    suspend fun awaitQrLogin(
        session: QrLoginSession,
        pollMillis: Long = config.pollIntervalMillis
    ): JsspaceTokens {
        while (true) {
            if (System.currentTimeMillis() >= session.expiresAtMillis) {
                throw JsspaceAuthException("expired", "二维码已失效，请重新获取")
            }
            val path = "/api/auth/qr/${Uri.encode(session.id)}/status?secret=${Uri.encode(session.secret)}"
            val json = request(path, "GET", null, null)
            when (JsspaceJson.string(json, "status")) {
                "confirmed" -> {
                    val ticket = JsspaceJson.string(json, "ticket")
                    if (ticket.isEmpty()) {
                        throw JsspaceAuthException("protocol", "扫码已确认但没有返回票据")
                    }
                    return exchangeTicket(ticket, null, session.secret)
                }
                "expired" -> throw JsspaceAuthException("expired", "二维码已失效或已被取消，请重新获取")
            }
            delay(pollMillis)
        }
    }

    /**
     * 手机客户端扫码后确认登录：用本机已登录的令牌授权另一台设备，不需要手机浏览器参与。
     * qrContent 是二维码原始内容（jsspace://qr?id=...），也兼容纯 id 或任何带 id 参数的链接。
     */
    suspend fun confirmQrLogin(qrContent: String) {
        val id = parseQrId(qrContent)
            ?: throw JsspaceAuthException("invalid_qr", "二维码内容无法识别")
        val token = accessToken()
            ?: throw JsspaceAuthException("unauthorized", "请先在本机登录后再确认")
        request("/api/auth/qr/${Uri.encode(id)}/confirm", "POST", JSONObject(), token)
    }

    private fun parseQrId(content: String): String? {
        val text = content.trim()
        if (text.isEmpty()) return null
        if (text.startsWith("jsspace://qr")) {
            return Uri.parse(text).getQueryParameter("id")
        }
        if (Regex("^[A-Za-z0-9_-]{8,64}$").matches(text)) {
            return text
        }
        return runCatching { Uri.parse(text).getQueryParameter("id") }.getOrNull()
    }

    // ---------- 令牌 ----------

    suspend fun exchangeTicket(
        ticket: String,
        codeVerifier: String? = null,
        qrSecret: String? = null
    ): JsspaceTokens {
        val body = JSONObject()
            .put("ticket", ticket)
            .put("clientId", config.clientId)
        if (!codeVerifier.isNullOrEmpty()) body.put("codeVerifier", codeVerifier)
        if (!qrSecret.isNullOrEmpty()) body.put("secret", qrSecret)
        val tokens = JsspaceJson.tokens(request("/api/auth/token", "POST", body, null))
        store.save(tokens)
        return tokens
    }

    suspend fun refreshTokens(refreshToken: String): JsspaceTokens {
        val body = JSONObject().put("refreshToken", refreshToken)
        val tokens = JsspaceJson.tokens(request("/api/auth/refresh", "POST", body, null))
        store.save(tokens)
        return tokens
    }

    suspend fun revoke(token: String) {
        if (token.isBlank()) return
        request("/api/auth/revoke", "POST", JSONObject().put("token", token), null)
    }

    /** 取可用访问令牌；未登录或刷新令牌失效时返回 null，不会抛异常。 */
    suspend fun accessToken(forceRefresh: Boolean = false): String? {
        val stored = store.load() ?: return null
        val threshold = stored.expiresAtMillis - REFRESH_AHEAD_MILLIS
        if (!forceRefresh && threshold > System.currentTimeMillis()) {
            return stored.accessToken
        }
        return refreshMutex.withLock {
            val current = store.load() ?: return@withLock null
            if (!forceRefresh && current.expiresAtMillis - REFRESH_AHEAD_MILLIS > System.currentTimeMillis()) {
                return@withLock current.accessToken
            }
            if (current.isRefreshExpired()) {
                store.clear()
                return@withLock null
            }
            try {
                refreshTokens(current.refreshToken).accessToken
            } catch (ex: JsspaceAuthException) {
                if (ex.isExpired) {
                    store.clear()
                    null
                } else {
                    throw ex
                }
            }
        }
    }

    suspend fun userInfo(): JsspaceUser? {
        val token = accessToken() ?: return null
        return try {
            val json = request("/api/auth/userinfo", "GET", null, token)
            JsspaceJson.user(json.optJSONObject("client"))
        } catch (ex: JsspaceAuthException) {
            if (ex.statusCode == 401) null else throw ex
        }
    }

    /** 退出登录：吊销刷新令牌并清空本地缓存。 */
    suspend fun signOut() {
        val stored = store.load()
        if (stored != null) {
            runCatching { revoke(stored.refreshToken) }
        }
        store.clear()
    }

    fun currentTokens(): JsspaceTokens? = store.load()

    // ---------- 网络 ----------

    private suspend fun request(
        path: String,
        method: String,
        body: JSONObject?,
        bearer: String?
    ): JSONObject = withContext(Dispatchers.IO) {
        val connection = (URL(baseUrl + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = config.timeoutSeconds * 1000
            readTimeout = config.timeoutSeconds * 1000
            setRequestProperty("Accept", "application/json")
            setRequestProperty("User-Agent", "JsspaceAuthAndroid/0.1")
            if (!bearer.isNullOrEmpty()) {
                setRequestProperty("Authorization", "Bearer $bearer")
            }
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
            }
        }
        try {
            if (body != null) {
                connection.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
            }
            val code = connection.responseCode
            val stream = if (code in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.bufferedReader(Charsets.UTF_8)?.use { it.readText() }.orEmpty()
            if (code !in 200..299) {
                throw toError(code, text)
            }
            if (text.isBlank()) JSONObject() else JSONObject(text)
        } catch (ex: JsspaceAuthException) {
            throw ex
        } catch (ex: org.json.JSONException) {
            throw JsspaceAuthException("protocol", "服务端返回内容无法解析", 0, ex)
        } catch (ex: java.io.IOException) {
            throw JsspaceAuthException("network", ex.message ?: "网络请求失败", 0, ex)
        } finally {
            connection.disconnect()
        }
    }

    private fun toError(code: Int, body: String): JsspaceAuthException {
        var error = "http_$code"
        var message = ""
        runCatching {
            val json = JSONObject(body)
            error = json.optString("error", error)
            message = json.optString("message", "")
        }
        return JsspaceAuthException(error, message.ifEmpty { "登录服务返回错误：$error" }, code)
    }

    private companion object {
        const val REFRESH_AHEAD_MILLIS = 5 * 60 * 1000L
    }
}
