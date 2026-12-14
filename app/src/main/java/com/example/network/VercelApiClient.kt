package com.example.network

import android.util.Base64
import java.net.URI
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.Certificate
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.Dispatcher
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject

import com.example.firebase.AdminLockoutRecord
import com.example.firebase.AdminVaultSecretsStatus
import com.example.firebase.AppTimestamp
import com.example.firebase.AppUserRecord
import com.example.firebase.BlockedDeviceRecord
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.TamperAlertRecord
import com.example.firebase.VipFreePostRecord
import com.example.firebase.VipKeyRecord
import java.util.Date

data class VercelVerifyResult(
  val ok: Boolean,
  val normalizedUrl: String = "",
  val certPinsCsv: String = "",
  val masterKeyReady: Boolean = false,
  val requestPassConfigured: Boolean = false,
  val message: String = "",
)

data class VercelSealResult(
  val ok: Boolean,
  val sealedVaultBlob: String = "",
  val vaultVersion: Long = 0L,
  val savedToFirestore: Boolean = false,
  val message: String = "",
)

data class VercelUnlockResult(
  val ok: Boolean,
  val secret: String = "",
  val errorCode: String = "",
  val message: String = "",
  val deviceBlocked: Boolean = false,
  val capturedPinsCsv: String = "",
)

data class VercelNotifPayload(
  val enabled: Boolean = false,
  val title: String = "",
  val message: String = "",
  val accent: String = "CYAN",
)

data class VercelRunGateResult(
  val ok: Boolean,
  val blocked: Boolean = false,
  val errorCode: String = "",
  val message: String = "",
  val activeUsersCount: Long = 0L,
  val blockedCount: Long = 0L,
  val crackAttemptsCount: Long = 0L,
  val syncedToFirestore: Boolean = false,
  val capturedPinsCsv: String = "",
  val notif: VercelNotifPayload? = null,
  val appSyncConfig: GlobalAppConfigRecord? = null,
  val appSyncPost: VipFreePostRecord? = null,
)

data class VercelCheckInResult(
  val ok: Boolean,
  val blocked: Boolean = false,
  val vipValid: Boolean = true,
  val vipCode: String = "OK",
  val vipError: String = "",
  val errorCode: String = "",
  val message: String = "",
  val activeUsersCount: Long = 0L,
  val syncedToFirestore: Boolean = false,
  val capturedPinsCsv: String = "",
  val notif: VercelNotifPayload? = null,
  val appSyncConfig: GlobalAppConfigRecord? = null,
  val appSyncPost: VipFreePostRecord? = null,
)

data class VercelPanelTelemetry(
  val ok: Boolean,
  val httpCode: Int = 0,
  val errorCode: String = "",
  val users: List<AppUserRecord> = emptyList(),
  val vipKeys: List<VipKeyRecord> = emptyList(),
  val blockedDevices: List<BlockedDeviceRecord> = emptyList(),
  val tamperAlerts: List<TamperAlertRecord> = emptyList(),
  val lockouts: List<AdminLockoutRecord> = emptyList(),
  val fullConfig: GlobalAppConfigRecord? = null,
  val freePost: VipFreePostRecord? = null,
  val vaultStatus: AdminVaultSecretsStatus? = null,
  val errorMessage: String = "",
)

data class VercelPanelActionResult(
  val ok: Boolean,
  val httpCode: Int = 0,
  val errorCode: String = "",
  val errorMessage: String = "",
  val rawJson: JSONObject? = null,
)

data class VercelAdminLoginResult(
  val ok: Boolean,
  val httpCode: Int = 0,
  val errorCode: String = "",
  val errorMessage: String = "",
  val locked: Boolean = false,
  val failedAttempts: Int = 0,
  val adminEmail: String = "",
  val passwordVersion: Int = 1,
  val sessionToken: String = "",
  val capturedPinsCsv: String = "",
)

data class VercelAdminSessionResult(
  val ok: Boolean,
  val httpCode: Int = 0,
  val valid: Boolean = false,
  val errorCode: String = "",
  val errorMessage: String = "",
  val adminEmail: String = "",
  val passwordVersion: Int = 1,
  val sessionToken: String = "",
)

data class VercelRedeemKeyResult(
  val ok: Boolean,
  val errorCode: String = "",
  val errorMessage: String = "",
  val deviceBlocked: Boolean = false,
  val keyId: String = "",
  val redeemedAtMs: Long = 0L,
  val expiresAtMs: Long = 0L,
  val durationHours: Long = 24L,
  val vipVaultVersion: Long = 0L,
  val capturedPinsCsv: String = "",
)

data class VercelVerifyKeyResult(
  val ok: Boolean,
  val valid: Boolean = false,
  val blocked: Boolean = false,
  val errorCode: String = "",
  val errorMessage: String = "",
  val durationHours: Long = 24L,
  val redeemedAtMs: Long = 0L,
  val expiresAtMs: Long = 0L,
)

data class VercelLockoutResult(
  val ok: Boolean,
  val failedAttempts: Int = 0,
  val locked: Boolean = false,
  val reason: String = "",
  val errorCode: String = "",
  val errorMessage: String = "",
)

object VercelApiClient {

  const val REQUIRED_GATEWAY_REV = 5
  private const val MIN_SUPPORTED_VERSION_CODE = 5
  private const val GCM_IV_LEN = 12
  private const val GCM_TAG_BITS = 128
  private val JSON_MEDIA_TYPE = "application/json; charset=utf-8".toMediaType()
  private val secureRandom = SecureRandom()
  private val sharedBaseClient: OkHttpClient by lazy {
    OkHttpClient.Builder()
      .connectionPool(ConnectionPool(8, 2, TimeUnit.MINUTES))
      .dispatcher(
        Dispatcher().apply {
          maxRequests = 32
          maxRequestsPerHost = 12
        },
      )
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
      .followRedirects(false)
      .followSslRedirects(false)
      .build()
  }

  fun normalizeVercelEndpoint(rawUrl: String): String {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return ""
    val withScheme = when {
      trimmed.startsWith("https://", ignoreCase = true) -> trimmed
      trimmed.startsWith("http://", ignoreCase = true) -> "https://" + trimmed.substring(7)
      else -> "https://$trimmed"
    }
    return try {
      val uri = URI(withScheme)
      if (!uri.scheme.equals("https", ignoreCase = true)) return ""
      val host = uri.host?.trim()?.lowercase().orEmpty()
      if (host.isEmpty() || !host.contains('.') || isDisallowedHost(host)) return ""
      val rawPath = uri.path?.trim().orEmpty()
      val finalPath = when {
        rawPath.isEmpty() || rawPath == "/" || rawPath.equals("/api", ignoreCase = true) || rawPath.equals("/api/", ignoreCase = true) -> "/api/v5"
        rawPath.endsWith("/") -> rawPath.dropLast(1)
        else -> rawPath
      }
      val portSuffix = if (uri.port != -1 && uri.port != 443) ":${uri.port}" else ""
      "https://$host$portSuffix$finalPath"
    } catch (_: Throwable) {
      ""
    }
  }

  private fun isDisallowedHost(host: String): Boolean {
    val clean = host.removePrefix("[").removeSuffix("]").lowercase()
    if (clean == "localhost" || clean.endsWith(".local") || clean.endsWith(".internal") || clean.endsWith(".localhost")) {
      return true
    }
    if (clean == "::1" || clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
      return true
    }
    val ipv4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""").matchEntire(clean)
    if (ipv4 != null) {
      val a = ipv4.groupValues[1].toIntOrNull() ?: return true
      val b = ipv4.groupValues[2].toIntOrNull() ?: return true
      if (a == 0 || a == 10 || a == 127) return true
      if (a == 169 && b == 254) return true
      if (a == 172 && b in 16..31) return true
      if (a == 192 && b == 168) return true
    }
    return false
  }

  fun extractHost(endpointUrl: String): String {
    return try {
      URI(endpointUrl).host?.trim()?.lowercase().orEmpty()
    } catch (_: Throwable) {
      ""
    }
  }

  fun parsePinsList(certPinsCsv: String): List<String> {
    return certPinsCsv.split(',')
      .map { it.trim() }
      .filter { it.startsWith("sha256/") && it.length >= 50 }
      .distinct()
  }

  fun buildPinnedClient(host: String, certPinsCsv: String): OkHttpClient {
    return buildPinnedClientWithTimeouts(
      host = host,
      certPinsCsv = certPinsCsv,
      connectSec = 12L,
      readSec = 18L,
      writeSec = 12L,
      callSec = 25L,
    )
  }

  private fun buildFastWatchdogClient(host: String, certPinsCsv: String): OkHttpClient {
    return buildPinnedClientWithTimeouts(
      host = host,
      certPinsCsv = certPinsCsv,
      connectSec = 3L,
      readSec = 4L,
      writeSec = 3L,
      callSec = 5L,
    )
  }

  private fun buildPinnedClientWithTimeouts(
    host: String,
    certPinsCsv: String,
    connectSec: Long,
    readSec: Long,
    writeSec: Long,
    callSec: Long,
  ): OkHttpClient {
    val pins = parsePinsList(certPinsCsv)
    val builder = sharedBaseClient.newBuilder()
      .connectTimeout(connectSec, TimeUnit.SECONDS)
      .readTimeout(readSec, TimeUnit.SECONDS)
      .writeTimeout(writeSec, TimeUnit.SECONDS)
      .callTimeout(callSec, TimeUnit.SECONDS)

    if (host.isNotBlank() && pins.isNotEmpty()) {
      val pinner = CertificatePinner.Builder().apply {
        for (pin in pins) {
          add(host, pin)
        }
      }.build()
      builder.certificatePinner(pinner)
    }
    return builder.build()
  }

  fun extractPinsCsv(certificates: List<Certificate>): String {
    if (certificates.isEmpty()) return ""
    return certificates.take(3)
      .mapNotNull { cert ->
        runCatching { CertificatePinner.pin(cert) }.getOrNull()
      }
      .distinct()
      .joinToString(",")
  }

  fun generateNonceHex(numBytes: Int = 16): String {
    val bytes = ByteArray(numBytes.coerceIn(8, 32))
    secureRandom.nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
  }

  fun hmacSha256Hex(secret: String, message: String): String {
    val mac = Mac.getInstance("HmacSHA256")
    mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    val digest = mac.doFinal(message.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun sha256Hex(input: String): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return digest.joinToString("") { "%02x".format(it) }
  }

  fun constantTimeEquals(a: String, b: String): Boolean {
    val ab = a.toByteArray(Charsets.UTF_8)
    val bb = b.toByteArray(Charsets.UTF_8)
    return MessageDigest.isEqual(ab, bb)
  }

  private fun parseSignedNotifPayload(
    json: JSONObject,
    hmacSecret: String,
    nonce: String,
  ): VercelNotifPayload? {
    val notifObj = json.optJSONObject("notif") ?: return null
    val notifSig = json.optString("notifSig", "").trim()
    if (notifSig.isBlank()) return null
    val enabled = notifObj.optBoolean("enabled", false)
    val rawTitle = notifObj.optString("title", "")
    val rawMessage = notifObj.optString("message", "")
    val rawAccent = notifObj.optString("accent", "CYAN")
    val flag = if (enabled) "1" else "0"
    val expectedSig = hmacSha256Hex(
      hmacSecret,
      "V5_NOTIF|$nonce|$flag|$rawTitle|$rawMessage|$rawAccent",
    )
    if (!constantTimeEquals(notifSig, expectedSig)) return null
    val cleanAccent = rawAccent.trim().uppercase().takeIf {
      it in setOf("GOLD", "CYAN", "EMERALD", "CRIMSON")
    } ?: "CYAN"
    return VercelNotifPayload(
      enabled = enabled,
      title = rawTitle.trim().take(100),
      message = rawMessage.trim().take(400),
      accent = cleanAccent,
    )
  }

  internal fun parseGlobalConfigJson(c: JSONObject): GlobalAppConfigRecord {
    return GlobalAppConfigRecord(
      maintenanceMode = c.optBoolean("maintenanceMode", false),
      maintenanceMessage = c.optString("maintenanceMessage", ""),
      vipOnlyLaunch = c.optBoolean("vipOnlyLaunch", false),
      terminalInputLocked = c.optBoolean("terminalInputLocked", false),
      blockNewRedemptions = c.optBoolean("blockNewRedemptions", false),
      allowDismissUpdate = c.optBoolean("allowDismissUpdate", true),
      forceUpdateTitle = c.optString("forceUpdateTitle", ""),
      announcement = c.optString("announcement", ""),
      bannerAccent = c.optString("bannerAccent", "GOLD"),
      notifEnabled = c.optBoolean("notifEnabled", false),
      notifTitle = c.optString("notifTitle", ""),
      notifMessage = c.optString("notifMessage", ""),
      notifAccent = c.optString("notifAccent", "CYAN"),
      groupJoinEnabled = c.optBoolean("groupJoinEnabled", false),
      groupJoinTitle = c.optString("groupJoinTitle", "Join Official Group"),
      groupJoinMessage = c.optString("groupJoinMessage", ""),
      groupJoinUrl = c.optString("groupJoinUrl", ""),
      forceUpdateUrl = c.optString("forceUpdateUrl", ""),
      supportUrl = c.optString("supportUrl", ""),
      channelUrl = c.optString("channelUrl", ""),
      appTitleOverride = c.optString("appTitleOverride", ""),
      appSubtitleOverride = c.optString("appSubtitleOverride", ""),
      terminalFontSizeSp = c.optInt("terminalFontSizeSp", 9).coerceIn(8, 16),
      maxTerminalLines = c.optInt("maxTerminalLines", 120).coerceIn(60, 2000),
      autoClearTopLogs = c.optBoolean("autoClearTopLogs", true),
      terminalLineSpacing = c.optString("terminalLineSpacing", "NORMAL"),
      showLineNumbers = c.optBoolean("showLineNumbers", false),
      terminalWordWrap = c.optBoolean("terminalWordWrap", false),
      showCopyLogBtn = c.optBoolean("showCopyLogBtn", true),
      confirmDeleteAccount = c.optBoolean("confirmDeleteAccount", true),
      lightingMode = c.optString("lightingMode", "STANDARD"),
      vipWingsEnabled = c.optBoolean("vipWingsEnabled", true),
      vipWelcomeNote = c.optString("vipWelcomeNote", ""),
      macro1Label = c.optString("macro1Label", "Input 1"),
      macro1Command = c.optString("macro1Command", "1"),
      macro2Label = c.optString("macro2Label", "Input 2"),
      macro2Command = c.optString("macro2Command", "2"),
      showLiveCounter = c.optBoolean("showLiveCounter", false),
      allowFloatingWindow = c.optBoolean("allowFloatingWindow", true),
      showQuickMacros = c.optBoolean("showQuickMacros", true),
      showDeleteAccountBtn = c.optBoolean("showDeleteAccountBtn", true),
      autoScrollTerminal = c.optBoolean("autoScrollTerminal", true),
      autoClearOnRestart = c.optBoolean("autoClearOnRestart", false),
      compactHeaderMode = c.optBoolean("compactHeaderMode", false),
      freeVaultVersion = c.optLong("freeVaultVersion", 0L).coerceAtLeast(0L),
      vipVaultVersion = c.optLong("vipVaultVersion", 0L).coerceAtLeast(0L),
      pinnedCertHashes = c.optString("pinnedCertHashes", ""),
      vercelApiUrl = c.optString("vercelApiUrl", ""),
      vercelCertPins = c.optString("vercelCertPins", ""),
      railwayRunnerUrl = c.optString("railwayRunnerUrl", ""),
      railwayRunnerImage = c.optString("railwayRunnerImage", ""),
      railwayRunnerRepo = c.optString("railwayRunnerRepo", ""),
      minAppVersionCode = c.optInt("minAppVersionCode", 5).coerceAtLeast(5),
    )
  }

  internal fun parseFreePostJson(p: JSONObject): VipFreePostRecord {
    return VipFreePostRecord(
      enabled = p.optBoolean("enabled", false),
      title = p.optString("title", "vip key free"),
      content = p.optString("content", ""),
      linkUrl = p.optString("linkUrl", ""),
    )
  }

  internal fun parseSignedAppSync(
    json: JSONObject,
    hmacSecret: String,
    gatewayRev: Int,
    serverTs: Long,
    nonce: String,
  ): Pair<GlobalAppConfigRecord, VipFreePostRecord>? {
    val rawSync = json.optString("appSyncJson", "").trim()
    val syncSig = json.optString("appSyncSig", "").trim()
    if (rawSync.isEmpty() || syncSig.isEmpty()) return null
    val expectedSig = hmacSha256Hex(
      hmacSecret,
      "V5_SYNC|$gatewayRev|$serverTs|$nonce|${sha256Hex(rawSync)}",
    )
    if (!constantTimeEquals(syncSig, expectedSig)) return null
    return try {
      val syncObj = JSONObject(rawSync)
      val c = syncObj.optJSONObject("config")
      val p = syncObj.optJSONObject("post")
      val cfg = if (c != null) parseGlobalConfigJson(c) else GlobalAppConfigRecord()
      val post = if (p != null) parseFreePostJson(p) else VipFreePostRecord()
      cfg to post
    } catch (_: Throwable) {
      null
    }
  }

  fun deriveEphemeralResponseKey(
    hmacSecret: String,
    nonce: String,
    ts: Long,
    deviceId: String,
  ): ByteArray {
    val material = "ARIYAN_V5_RESP|$hmacSecret|$nonce|$ts|$deviceId"
    return MessageDigest.getInstance("SHA-256").digest(material.toByteArray(Charsets.UTF_8))
  }

  fun encryptEphemeralEnvelope(
    keyBytes: ByteArray,
    plaintext: String,
    aad: String,
  ): Triple<String, String, String> {
    val iv = ByteArray(GCM_IV_LEN)
    secureRandom.nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
    cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
    val out = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))
    val ct = out.copyOfRange(0, out.size - 16)
    val tag = out.copyOfRange(out.size - 16, out.size)
    return Triple(
      Base64.encodeToString(iv, Base64.NO_WRAP),
      Base64.encodeToString(ct, Base64.NO_WRAP),
      Base64.encodeToString(tag, Base64.NO_WRAP),
    )
  }

  fun decryptEphemeralEnvelope(
    keyBytes: ByteArray,
    ivB64: String,
    ctB64: String,
    tagB64: String,
    aad: String,
  ): String? {
    return try {
      val iv = Base64.decode(ivB64, Base64.NO_WRAP)
      val ct = Base64.decode(ctB64, Base64.NO_WRAP)
      val tag = Base64.decode(tagB64, Base64.NO_WRAP)
      if (iv.size != GCM_IV_LEN || tag.size != 16 || ct.isEmpty()) return null
      val combined = ByteArray(ct.size + tag.size)
      System.arraycopy(ct, 0, combined, 0, ct.size)
      System.arraycopy(tag, 0, combined, ct.size, tag.size)
      val cipher = Cipher.getInstance("AES/GCM/NoPadding")
      cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(GCM_TAG_BITS, iv))
      cipher.updateAAD(aad.toByteArray(Charsets.UTF_8))
      val plain = cipher.doFinal(combined)
      val text = String(plain, Charsets.UTF_8)
      plain.fill(0)
      text
    } catch (_: Throwable) {
      null
    }
  }

  suspend fun verifyAndPinEndpoint(
    rawUrl: String,
    hmacSecret: String,
    adminSecret: String,
    requestPass: String,
  ): VercelVerifyResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelVerifyResult(ok = false, message = "Enter a valid Vercel HTTPS URL.")
    }
    if (hmacSecret.trim().length < 16 || adminSecret.trim().length < 12) {
      return@withContext VercelVerifyResult(
        ok = false,
        message = "Enter HMAC Secret (16+ chars) and Admin Secret (12+ chars) first.",
      )
    }
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    val cleanReqPass = requestPass.trim()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val reqPassDigest = sha256Hex("ARIYAN_V5_REQ|$cleanReqPass")
    val canonical = "V5_VERIFY|$ts|$nonce|$adminDigest|$reqPassDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "verify")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("adminDigest", adminDigest)
      put("requestPassDigest", reqPassDigest)
    }.toString()

    var currentEndpoint = endpoint
    var redirectCount = 0
    try {
      while (true) {
        val currentHost = extractHost(currentEndpoint)
        val client = buildPinnedClient(currentHost, "")
        val request = Request.Builder()
          .url("$currentEndpoint?op=verify")
          .header("Content-Type", "application/json")
          .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
          .header("X-Ariyan-Ts", ts.toString())
          .header("X-Ariyan-Nonce", nonce)
          .header("X-Ariyan-Sig", sig)
          .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
          .build()

        client.newCall(request).execute().use { resp ->
          if (resp.code in listOf(301, 302, 307, 308) && redirectCount == 0) {
            val loc = resp.header("Location").orEmpty()
            val redirected = normalizeVercelEndpoint(loc)
            if (redirected.isNotBlank() && redirected != currentEndpoint) {
              currentEndpoint = redirected
              redirectCount++
              return@use
            }
          }
          val pinsCsv = extractPinsCsv(resp.handshake?.peerCertificates.orEmpty())
          val rawBody = resp.body?.string().orEmpty()
          val json = runCatching { JSONObject(rawBody) }.getOrNull()
          if (!resp.isSuccessful || json == null) {
            val rawErr = json?.optString("error")?.takeIf { it.isNotBlank() }.orEmpty()
            val errCode = json?.optString("code").orEmpty()
            val errMsg = when {
              resp.code == 404 ->
                "/api/v5 not found on Vercel (HTTP 404). Place the file at 'api/v5.js' in your project and redeploy."
              json == null && (resp.code == 401 || resp.code == 403) ->
                "Vercel Deployment Protection or SSO Auth is enabled (HTTP ${resp.code}). Disable Deployment Protection in Vercel Settings."
              resp.code == 405 ->
                "This endpoint is not running as a Serverless Function (HTTP 405). Deploy 'api/v5.js' and 'vercel.json' properly."
              resp.code in listOf(301, 302, 307, 308) ->
                "Vercel domain redirected (${resp.code}). Paste the exact final https://.../api/v5 deployment URL and retry."
              resp.code == 503 || rawErr.contains("incomplete", ignoreCase = true) ->
                "An outdated or unconfigured api/v5.js is deployed here. Save/Copy the latest 'api/v5.js' above, redeploy to Vercel, and tap Verify."
              errCode == "EXPIRED_NONCE" ->
                "Device clock is off by more than 90 seconds. Set phone Date & Time to 'Automatic' and retry Verify."
              resp.code == 401 || resp.code == 403 ->
                "Hidden Passport mismatch with deployed api/v5.js ($rawErr). Redeploy the latest 'api/v5.js' to Vercel."
              else ->
                rawErr.ifBlank { "Vercel server error (HTTP ${resp.code})" }
            }
            return@withContext VercelVerifyResult(ok = false, message = errMsg)
          }
          val okFlag = json.optBoolean("ok", false)
          val gatewayRev = json.optInt("gatewayRev", 0)
          if (gatewayRev < REQUIRED_GATEWAY_REV) {
            return@withContext VercelVerifyResult(
              ok = false,
              message = "Outdated api/v5.js deployed (rev $gatewayRev < $REQUIRED_GATEWAY_REV). Save/Copy the latest api/v5.js and redeploy to Vercel.",
            )
          }
          val echoNonce = json.optString("nonce")
          val serverTs = json.optLong("serverTs", 0L)
          val masterReady = json.optBoolean("masterKeyReady", false)
          val reqPassOk = json.optBoolean("requestPassMatched", false)
          val respSig = json.optString("sig")
          val expectedRespSig = hmacSha256Hex(
            cleanHmac,
            "V5_VERIFY_RESP|$gatewayRev|$serverTs|$echoNonce|$masterReady|$reqPassOk",
          )
          if (!okFlag || echoNonce != nonce || !constantTimeEquals(respSig, expectedRespSig)) {
            return@withContext VercelVerifyResult(
              ok = false,
              message = "Vercel response signature or Hidden Passport HMAC mismatch. Redeploy latest api/v5.js and retry.",
            )
          }
          if (!masterReady) {
            return@withContext VercelVerifyResult(
              ok = false,
              message = "ARIYAN_VAULT_MASTER_KEY is not configured in Vercel api/v5.js.",
            )
          }
          if (!reqPassOk) {
            return@withContext VercelVerifyResult(
              ok = false,
              message = "ARIYAN_REQUEST_PASS on Vercel does not match this app's Request Password.",
            )
          }
          if (pinsCsv.isBlank()) {
            return@withContext VercelVerifyResult(
              ok = false,
              message = "Could not capture TLS certificate pin.",
            )
          }
          return@withContext VercelVerifyResult(
            ok = true,
            normalizedUrl = currentEndpoint,
            certPinsCsv = pinsCsv,
            masterKeyReady = true,
            requestPassConfigured = true,
            message = "Vercel API verified and TLS certificate pinned successfully!",
          )
        }
      }
      @Suppress("UNREACHABLE_CODE")
      return@withContext VercelVerifyResult(ok = false, message = "Verification aborted unexpectedly.")
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      return@withContext VercelVerifyResult(
        ok = false,
        message = "Failed to connect to Vercel server ($detail).",
      )
    }
  }

  suspend fun sealVaultViaVercel(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    freePass: String,
    vipPass: String,
    vaultVersion: Long,
  ): VercelSealResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelSealResult(ok = false, message = "Vercel URL is not configured.")
    }
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    if (cleanHmac.length < 16 || cleanAdmin.length < 12) {
      return@withContext VercelSealResult(ok = false, message = "HMAC Secret or Admin Secret is invalid.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val canonical = "V5_SEAL|$ts|$nonce|$adminDigest|$vaultVersion"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    // Encrypt admin payload for transit using SHA-256(hmac + adminSecret + nonce + ts)
    val transportKey = MessageDigest.getInstance("SHA-256")
      .digest("ARIYAN_V5_SEAL_REQ|$cleanHmac|$cleanAdmin|$nonce|$ts".toByteArray(Charsets.UTF_8))
    val plainPayload = JSONObject().apply {
      put("freePass", freePass)
      put("vipPass", vipPass)
      put("vaultVersion", vaultVersion)
    }.toString()
    val (ivB64, ctB64, tagB64) = encryptEphemeralEnvelope(
      keyBytes = transportKey,
      plaintext = plainPayload,
      aad = "$nonce|$ts|SEAL",
    )

    val bodyJson = JSONObject().apply {
      put("op", "seal-vault")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("vaultVersion", vaultVersion)
      put("adminDigest", adminDigest)
      put("iv", ivB64)
      put("ct", ctB64)
      put("tag", tagB64)
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=seal-vault")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (!resp.isSuccessful || json == null) {
          val err = json?.optString("error")?.takeIf { it.isNotBlank() } ?: "Seal failed (${resp.code})"
          return@withContext VercelSealResult(ok = false, message = err)
        }
        val okFlag = json.optBoolean("ok", false)
        val echoNonce = json.optString("nonce")
        val sealedBlob = json.optString("sealedVaultBlob")
        val savedFirestore = json.optBoolean("savedToFirestore", false)
        val respVersion = json.optLong("vaultVersion", vaultVersion)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_SEAL_RESP|$echoNonce|$respVersion|${sha256Hex(sealedBlob)}",
        )
        if (!okFlag || echoNonce != nonce || sealedBlob.isBlank() || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelSealResult(ok = false, message = "Vercel vault seal signature verification failed.")
        }
        VercelSealResult(
          ok = true,
          sealedVaultBlob = sealedBlob,
          vaultVersion = respVersion,
          savedToFirestore = savedFirestore,
          message = "Vault passwords encrypted with Vercel Master Key.",
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelSealResult(ok = false, message = "Vercel seal error ($detail).")
    }
  }

  suspend fun requestRuntimeUnlock(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    mode: String,
    vipKeyId: String,
    apkCertSha256: String,
    integrityToken: String,
    sealedVaultBlob: String,
  ): VercelUnlockResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_ENDPOINT", message = "Gateway endpoint is not configured.")
    }
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelUnlockResult(ok = false, errorCode = "NO_CRED", message = "API request credentials are missing.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanMode = mode.trim().uppercase()
    val cleanVipKey = vipKeyId.trim()
    val canonical = "V5_UNLOCK|$ts|$nonce|$deviceId|$cleanMode|$cleanVipKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "unlock")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(64))
      put("mode", cleanMode)
      put("vipKeyId", cleanVipKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
      put("integrityToken", integrityToken)
      if (sealedVaultBlob.isNotBlank()) {
        put("sealedVaultBlob", sealedVaultBlob)
      }
    }.toString()

    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=unlock")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelUnlockResult(ok = false, errorCode = "BAD_JSON", message = "Invalid server response.")

        val blocked = json.optBoolean("blocked", false)
        if (blocked) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DEVICE_BLOCKED",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "Device blocked by server.",
            deviceBlocked = true,
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "Unlock denied (${resp.code})",
          )
        }

        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val ivB64 = json.optString("iv")
        val ctB64 = json.optString("ct")
        val tagB64 = json.optString("tag")
        val respSig = json.optString("sig")

        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_UNLOCK_RESP|$serverTs|$echoNonce|$deviceId|$cleanMode|$ivB64|$ctB64|$tagB64",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "SIG_MISMATCH",
            message = "Server signature mismatch!",
          )
        }

        val ephKey = deriveEphemeralResponseKey(cleanHmac, nonce, ts, deviceId)
        val plain = decryptEphemeralEnvelope(
          keyBytes = ephKey,
          ivB64 = ivB64,
          ctB64 = ctB64,
          tagB64 = tagB64,
          aad = "$nonce|$ts|$deviceId|$cleanMode",
        )
        ephKey.fill(0)

        if (plain.isNullOrEmpty()) {
          return@withContext VercelUnlockResult(
            ok = false,
            errorCode = "DECRYPT_FAIL",
            message = "Failed to decrypt runtime secret.",
          )
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        VercelUnlockResult(ok = true, secret = plain, capturedPinsCsv = capturedPins)
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelUnlockResult(
        ok = false,
        errorCode = "NETWORK_FAIL",
        message = "Failed to connect to gateway server ($detail).",
      )
    }
  }

  suspend fun verifyPreRun(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    mode: String,
    vipKeyId: String,
    apkCertSha256: String,
    appVersion: String,
  ): VercelRunGateResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    if (endpoint.isBlank()) {
      return@withContext VercelRunGateResult(ok = false, errorCode = "NO_ENDPOINT", message = "Gateway endpoint is not configured.")
    }
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelRunGateResult(ok = false, errorCode = "NO_CRED", message = "API credentials unavailable.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val cleanMode = mode.trim().uppercase()
    val cleanVipKey = vipKeyId.trim()
    val canonical = "V5_RUN_GATE|$ts|$nonce|$deviceId|$cleanMode|$cleanVipKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "verify-run")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(64))
      put("appVersion", appVersion.take(24))
      put("mode", cleanMode)
      put("vipKeyId", cleanVipKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
    }.toString()

    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=verify-run")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        if (json == null) {
          val errCode = if (resp.code == 404 || resp.code == 405) "OUTDATED_GATEWAY" else "HTTP_${resp.code}"
          val errMsg = when (resp.code) {
            404, 405 -> "Server gateway endpoint unavailable (HTTP ${resp.code})."
            else -> "Invalid server response (HTTP ${resp.code})."
          }
          return@withContext VercelRunGateResult(ok = false, errorCode = errCode, message = errMsg)
        }

        val blocked = json.optBoolean("blocked", false)
        if (blocked) {
          return@withContext VercelRunGateResult(
            ok = false,
            blocked = true,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "DEVICE_BLOCKED",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "This device is permanently blocked.",
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "Server verification denied (${resp.code}).",
          )
        }

        val gatewayRev = json.optInt("gatewayRev", 0)
        if (gatewayRev < REQUIRED_GATEWAY_REV) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = "OUTDATED_GATEWAY",
            message = "Server update required (rev $gatewayRev < $REQUIRED_GATEWAY_REV).",
          )
        }

        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val allowed = json.optBoolean("allowed", false)
        val respBlocked = json.optBoolean("blocked", false)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_RUN_GATE_RESP|$gatewayRev|$serverTs|$echoNonce|$deviceId|$allowed|$respBlocked",
        )
        if (echoNonce != nonce || !allowed || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelRunGateResult(
            ok = false,
            errorCode = "SIG_MISMATCH",
            message = "Gateway signature mismatch.",
          )
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        val parsedNotif = parseSignedNotifPayload(json, cleanHmac, nonce)
        val parsedSync = parseSignedAppSync(json, cleanHmac, gatewayRev, serverTs, nonce)
        VercelRunGateResult(
          ok = true,
          blocked = false,
          activeUsersCount = json.optLong("activeUsersCount", 0L),
          blockedCount = json.optLong("blockedCount", 0L),
          crackAttemptsCount = json.optLong("crackAttemptsCount", 0L),
          syncedToFirestore = json.optBoolean("syncedToFirestore", false),
          capturedPinsCsv = capturedPins,
          notif = parsedNotif,
          appSyncConfig = parsedSync?.first,
          appSyncPost = parsedSync?.second,
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelRunGateResult(
        ok = false,
        errorCode = "NETWORK_FAIL",
        message = "Gateway verification failed ($detail). Check internet connection.",
      )
    }
  }

  suspend fun reportMemberCheckIn(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    appVersion: String,
    vipActive: Boolean,
    vipKeyId: String,
    apkCertSha256: String,
  ): VercelCheckInResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val pins = parsePinsList(certPinsCsv)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty()) {
      return@withContext VercelCheckInResult(ok = false, errorCode = "NO_CONFIG", message = "Gateway config missing.")
    }

    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val vipFlag = if (vipActive) "1" else "0"
    val canonical = "V5_CHECKIN|$ts|$nonce|$deviceId|$vipFlag|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "checkin")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(120))
      put("appVersion", appVersion.take(24))
      put("vipActive", vipActive)
      put("vipKeyId", vipKeyId.trim())
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
    }.toString()

    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=checkin")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()

    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelCheckInResult(ok = false, errorCode = "HTTP_${resp.code}", message = "Invalid response.")

        if (json.optBoolean("blocked", false)) {
          return@withContext VercelCheckInResult(
            ok = false,
            blocked = true,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "DEVICE_BLOCKED",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "This device is blocked.",
          )
        }
        val gatewayRev = json.optInt("gatewayRev", 0)
        if (!resp.isSuccessful || !json.optBoolean("ok", false) || gatewayRev < REQUIRED_GATEWAY_REV) {
          return@withContext VercelCheckInResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            message = json.optString("error").takeIf { it.isNotBlank() } ?: "Check-in rejected (${resp.code}).",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val respBlocked = json.optBoolean("blocked", false)
        val vipValid = json.optBoolean("vipValid", true)
        val vipCode = json.optString("vipCode", "OK")
        val vipError = json.optString("vipError", "")
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_CHECKIN_RESP|$gatewayRev|$serverTs|$echoNonce|$deviceId|$respBlocked|$vipValid|$vipCode",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelCheckInResult(ok = false, errorCode = "SIG_MISMATCH", message = "Signature mismatch.")
        }
        val capturedPins = if (pins.isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        val parsedNotif = parseSignedNotifPayload(json, cleanHmac, nonce)
        val parsedSync = parseSignedAppSync(json, cleanHmac, gatewayRev, serverTs, nonce)
        VercelCheckInResult(
          ok = true,
          vipValid = vipValid,
          vipCode = vipCode,
          vipError = vipError,
          activeUsersCount = json.optLong("activeUsersCount", 0L),
          syncedToFirestore = json.optBoolean("syncedToFirestore", false),
          capturedPinsCsv = capturedPins,
          notif = parsedNotif,
          appSyncConfig = parsedSync?.first,
          appSyncPost = parsedSync?.second,
        )
      }
    } catch (t: Throwable) {
      VercelCheckInResult(ok = false, errorCode = "NETWORK_FAIL", message = t.message.orEmpty())
    }
  }

  suspend fun fetchPanelStatus(
    rawUrl: String,
    certPinsCsv: String,
    adminSecret: String,
    sessionToken: String = "",
    includeVaultPlain: Boolean = false,
    force: Boolean = true,
    knownUsers: List<AppUserRecord> = emptyList(),
  ): VercelPanelTelemetry = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanAdmin = adminSecret.trim()
    val cleanTok = sessionToken.trim()
    if (endpoint.isBlank() || (cleanAdmin.isEmpty() && cleanTok.isEmpty())) {
      return@withContext VercelPanelTelemetry(ok = false, errorMessage = "Vercel endpoint or admin credentials missing.")
    }
    val host = extractHost(endpoint)
    val knownArr = JSONArray()
    if (force && knownUsers.isNotEmpty()) {
      knownUsers.take(350).forEach { user ->
        val devId = user.deviceId.ifBlank { user.id }.trim().lowercase()
        if (devId.isNotEmpty()) {
          knownArr.put(
            JSONObject().apply {
              put("deviceId", devId)
              put("deviceName", user.deviceName.ifBlank { "Android Device" })
              put("appVersion", user.appVersion.ifBlank { "5.0" })
              put("vipActive", user.vipActive)
              put("firstSeen", user.firstSeenAt?.toDate()?.time ?: 0L)
              put("lastSeen", user.lastSeenAt?.toDate()?.time ?: 0L)
            },
          )
        }
      }
    }
    val bodyJson = JSONObject().apply {
      put("op", "panel-status")
      if (cleanAdmin.isNotEmpty()) put("adminSecret", cleanAdmin)
      if (cleanTok.isNotEmpty()) put("sessionToken", cleanTok)
      if (includeVaultPlain) put("includeVaultPlain", true)
      put("force", force)
      if (knownArr.length() > 0) {
        put("knownUsers", knownArr)
      }
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=panel-status")
      .header("Content-Type", "application/json")
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelPanelTelemetry(ok = false, httpCode = resp.code, errorMessage = "Invalid JSON response.")
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelPanelTelemetry(
            ok = false,
            httpCode = resp.code,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Panel fetch failed (${resp.code})",
          )
        }
        val telemetry = json.optJSONObject("telemetry")
          ?: return@withContext VercelPanelTelemetry(ok = true, httpCode = resp.code)

        fun tsFromMs(ms: Long): AppTimestamp? = if (ms > 0L) AppTimestamp(Date(ms)) else null

        val usersArr = telemetry.optJSONArray("users")
        val users = buildList {
          if (usersArr != null) {
            for (i in 0 until usersArr.length()) {
              val o = usersArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              val lastMs = o.optLong("lastSeen", 0L)
              val firstMs = o.optLong("firstSeen", lastMs)
              add(
                AppUserRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  appVersion = o.optString("appVersion", "5.0"),
                  vipActive = o.optBoolean("vipActive", false),
                  firstSeenAt = tsFromMs(firstMs),
                  lastSeenAt = tsFromMs(lastMs),
                ),
              )
            }
          }
        }

        val keysArr = telemetry.optJSONArray("vipKeys")
        val vipKeys = buildList {
          if (keysArr != null) {
            for (i in 0 until keysArr.length()) {
              val o = keysArr.optJSONObject(i) ?: continue
              val kid = o.optString("keyId", o.optString("id", "")).trim()
              if (kid.isEmpty()) continue
              val durHours = o.optLong("durationHours", 0L)
              val durDays = o.optInt("durationDays", 1).coerceIn(1, 30)
              val maxU = o.optInt("maxUsers", 1).coerceAtLeast(1)
              val usedCnt = o.optInt("usedCount", o.optInt("redemptionCount", 0)).coerceAtLeast(0)
              add(
                VipKeyRecord(
                  id = kid,
                  active = o.optBoolean("active", false),
                  deleted = o.optBoolean("deleted", false),
                  durationDays = durDays,
                  durationHours = if (durHours > 0L) durHours else durDays * 24L,
                  maxUsers = maxU,
                  usedCount = usedCnt,
                  note = o.optString("note", ""),
                  used = o.optBoolean("used", usedCnt >= maxU),
                  usedByDeviceId = o.optString("usedByDeviceId", ""),
                  usedByDeviceName = o.optString("usedByDeviceName", ""),
                  vipVaultVersion = o.optLong("vipVaultVersion", 0L),
                  redeemedAt = tsFromMs(o.optLong("redeemedAt", 0L)),
                  createdAt = tsFromMs(o.optLong("createdAt", 0L)),
                  updatedAt = tsFromMs(o.optLong("updatedAt", 0L)),
                ),
              )
            }
          }
        }

        val blockedArr = telemetry.optJSONArray("blockedDevices")
        val blockedDevices = buildList {
          if (blockedArr != null) {
            for (i in 0 until blockedArr.length()) {
              val o = blockedArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              add(
                BlockedDeviceRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  reason = o.optString("reason", ""),
                  source = o.optString("source", "ADMIN"),
                  appVersion = o.optString("appVersion", ""),
                  blocked = true,
                  blockedAt = tsFromMs(o.optLong("blockedAt", 0L)),
                  updatedAt = tsFromMs(o.optLong("updatedAt", 0L)),
                ),
              )
            }
          }
        }

        val alertsArr = telemetry.optJSONArray("crackAlerts")
        val tamperAlerts = buildList {
          if (alertsArr != null) {
            for (i in 0 until alertsArr.length()) {
              val o = alertsArr.optJSONObject(i) ?: continue
              val aid = o.optString("alertId", o.optString("_docId", "")).trim()
              if (aid.isEmpty()) continue
              val createdMs = o.optLong("createdAt", o.optLong("ts", 0L))
              add(
                TamperAlertRecord(
                  id = aid,
                  alertId = aid,
                  deviceId = o.optString("deviceId", "").trim().lowercase(),
                  deviceName = o.optString("deviceName", "Android Device"),
                  reason = o.optString("reason", ""),
                  source = o.optString("source", "TAMPER_SHIELD"),
                  appVersion = o.optString("appVersion", "5.0"),
                  read = o.optBoolean("read", false),
                  createdAt = tsFromMs(createdMs),
                  updatedAt = tsFromMs(o.optLong("updatedAt", createdMs)),
                ),
              )
            }
          }
        }

        val lockoutsArr = telemetry.optJSONArray("lockouts")
        val lockouts = buildList {
          if (lockoutsArr != null) {
            for (i in 0 until lockoutsArr.length()) {
              val o = lockoutsArr.optJSONObject(i) ?: continue
              val devId = o.optString("deviceId", "").trim().lowercase()
              if (devId.isEmpty()) continue
              add(
                AdminLockoutRecord(
                  id = devId,
                  deviceId = devId,
                  deviceName = o.optString("deviceName", "Android Device"),
                  failedAttempts = o.optInt("failedAttempts", 0),
                  locked = o.optBoolean("locked", false),
                  reason = o.optString("reason", ""),
                  lastAttemptAt = tsFromMs(o.optLong("lastAttemptAt", 0L)),
                  lockedAt = tsFromMs(o.optLong("lockedAt", 0L)),
                  updatedAt = tsFromMs(o.optLong("updatedAt", 0L)),
                ),
              )
            }
          }
        }

        val parsedGlobalCfg = json.optJSONObject("globalConfig")?.let { parseGlobalConfigJson(it) }
        val parsedFreePost = json.optJSONObject("freePost")?.let { parseFreePostJson(it) }
        val parsedVaultStatus = json.optJSONObject("vercelVault")?.let { v ->
          AdminVaultSecretsStatus(
            hasFreePassword = v.optBoolean("hasFreePassword", false),
            hasVipPassword = v.optBoolean("hasVipPassword", false),
            freePassword = v.optString("freePassword", ""),
            vipPassword = v.optString("vipPassword", ""),
            freeVaultVersion = v.optLong("freeVaultVersion", 0L),
            vipVaultVersion = v.optLong("vipVaultVersion", 0L),
            sealedByVercel = v.optBoolean("sealedPresent", false),
          )
        }

        VercelPanelTelemetry(
          ok = true,
          httpCode = resp.code,
          users = users,
          vipKeys = vipKeys,
          blockedDevices = blockedDevices,
          tamperAlerts = tamperAlerts,
          lockouts = lockouts,
          fullConfig = parsedGlobalCfg,
          freePost = parsedFreePost,
          vaultStatus = parsedVaultStatus,
        )
      }
    } catch (t: Throwable) {
      VercelPanelTelemetry(ok = false, errorMessage = t.message.orEmpty())
    }
  }

  suspend fun sendPanelAction(
    rawUrl: String,
    certPinsCsv: String,
    adminSecret: String,
    sessionToken: String = "",
    action: String,
    data: JSONObject = JSONObject(),
  ): VercelPanelActionResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanAdmin = adminSecret.trim()
    val cleanTok = sessionToken.trim()
    val cleanAction = action.trim()
    if (endpoint.isBlank() || (cleanAdmin.isEmpty() && cleanTok.isEmpty()) || cleanAction.isEmpty()) {
      return@withContext VercelPanelActionResult(ok = false, errorMessage = "Vercel endpoint or admin credentials missing.")
    }
    val host = extractHost(endpoint)
    val bodyJson = JSONObject().apply {
      put("op", "panel-action")
      if (cleanAdmin.isNotEmpty()) put("adminSecret", cleanAdmin)
      if (cleanTok.isNotEmpty()) put("sessionToken", cleanTok)
      put("action", cleanAction)
      put("data", data)
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=panel-action")
      .header("Content-Type", "application/json")
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
        val okFlag = resp.isSuccessful && json?.optBoolean("ok", false) == true
        val errCode = json?.optString("code").orEmpty()
        val errMsg = json?.optString("error")?.takeIf { it.isNotBlank() }
          ?: if (!okFlag) "Panel action failed (HTTP ${resp.code})" else ""
        VercelPanelActionResult(ok = okFlag, httpCode = resp.code, errorCode = errCode, errorMessage = errMsg, rawJson = json)
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelPanelActionResult(ok = false, errorMessage = detail)
    }
  }

  suspend fun adminLogin(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    deviceId: String,
    deviceName: String,
    email: String,
    password: String,
  ): VercelAdminLoginResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanEmail = email.trim().lowercase()
    val cleanDevId = deviceId.trim().lowercase()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanEmail.isEmpty()) {
      return@withContext VercelAdminLoginResult(ok = false, errorCode = "NO_CONFIG", errorMessage = "Vercel endpoint or credentials not configured.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val passDigest = sha256Hex(password)
    val canonical = "V5_ADM_LOGIN|$ts|$nonce|$cleanDevId|$cleanEmail|$passDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "admin-login")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", cleanDevId)
      put("deviceName", deviceName.take(120))
      put("email", cleanEmail)
      put("password", password)
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=admin-login")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelAdminLoginResult(
            ok = false,
            httpCode = resp.code,
            errorCode = "HTTP_${resp.code}",
            errorMessage = "Invalid server response (HTTP ${resp.code}).",
          )
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelAdminLoginResult(
            ok = false,
            httpCode = resp.code,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Admin login failed (${resp.code})",
            locked = json.optBoolean("locked", false),
            failedAttempts = json.optInt("failedAttempts", 0),
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val respEmail = json.optString("adminEmail", cleanEmail).trim().lowercase()
        val pVer = json.optInt("passwordVersion", 1)
        val tok = json.optString("sessionToken", "").trim()
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(cleanHmac, "V5_ADM_LOGIN_RESP|$serverTs|$echoNonce|$respEmail|$pVer")
        if (echoNonce != nonce || tok.isEmpty() || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelAdminLoginResult(ok = false, errorCode = "SIG_MISMATCH", errorMessage = "Server response signature mismatch.")
        }
        val capturedPins = if (parsePinsList(certPinsCsv).isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        VercelAdminLoginResult(
          ok = true,
          httpCode = resp.code,
          adminEmail = respEmail,
          passwordVersion = pVer,
          sessionToken = tok,
          capturedPinsCsv = capturedPins,
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelAdminLoginResult(ok = false, errorCode = "NETWORK_FAIL", errorMessage = "Network error ($detail)")
    }
  }

  suspend fun verifyAdminSession(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    sessionToken: String,
  ): VercelAdminSessionResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanTok = sessionToken.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanTok.isEmpty()) {
      return@withContext VercelAdminSessionResult(ok = false, valid = false, errorCode = "NO_CRED", errorMessage = "Session credentials missing.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_ADM_CHK|$ts|$nonce|${sha256Hex(cleanTok)}"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "admin-verify-session")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("sessionToken", cleanTok)
    }.toString()
    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=admin-verify-session")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelAdminSessionResult(ok = false, valid = false, httpCode = resp.code, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid response.")
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelAdminSessionResult(
            ok = false,
            valid = false,
            httpCode = resp.code,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Session expired or invalid",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val valid = json.optBoolean("valid", false)
        val pVer = json.optInt("passwordVersion", 1)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(cleanHmac, "V5_ADM_CHK_RESP|$serverTs|$echoNonce|$valid|$pVer")
        if (echoNonce != nonce || !valid || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelAdminSessionResult(ok = false, valid = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        VercelAdminSessionResult(
          ok = true,
          httpCode = resp.code,
          valid = true,
          adminEmail = json.optString("adminEmail", ""),
          passwordVersion = pVer,
          sessionToken = cleanTok,
        )
      }
    } catch (t: Throwable) {
      VercelAdminSessionResult(ok = false, valid = false, errorCode = "NETWORK_FAIL", errorMessage = t.message.orEmpty())
    }
  }

  suspend fun changeAdminPassword(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    sessionToken: String,
    currentPassword: String,
    newPassword: String,
  ): VercelAdminSessionResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanTok = sessionToken.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanTok.isEmpty()) {
      return@withContext VercelAdminSessionResult(ok = false, errorCode = "NO_CRED", errorMessage = "Session token required.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_ADM_PWD|$ts|$nonce|${sha256Hex(cleanTok)}|${sha256Hex(newPassword)}"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "admin-change-password")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("sessionToken", cleanTok)
      put("currentPassword", currentPassword)
      put("newPassword", newPassword)
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=admin-change-password")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelAdminSessionResult(ok = false, httpCode = resp.code, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid response.")
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelAdminSessionResult(
            ok = false,
            httpCode = resp.code,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Password change failed (${resp.code})",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val pVer = json.optInt("passwordVersion", 1)
        val nextTok = json.optString("sessionToken", "").trim()
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(cleanHmac, "V5_ADM_PWD_RESP|$serverTs|$echoNonce|$pVer")
        if (echoNonce != nonce || nextTok.isEmpty() || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelAdminSessionResult(ok = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        VercelAdminSessionResult(
          ok = true,
          httpCode = resp.code,
          valid = true,
          adminEmail = json.optString("adminEmail", ""),
          passwordVersion = pVer,
          sessionToken = nextTok,
        )
      }
    } catch (t: Throwable) {
      VercelAdminSessionResult(ok = false, errorCode = "NETWORK_FAIL", errorMessage = t.message.orEmpty())
    }
  }

  suspend fun redeemVipKey(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    vipKeyId: String,
    apkCertSha256: String,
    adminSecret: String = "",
    sessionToken: String = "",
    isAdmin: Boolean = false,
  ): VercelRedeemKeyResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    val cleanDevId = deviceId.trim().lowercase()
    val cleanKey = vipKeyId.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || cleanDevId.isEmpty() || cleanKey.isEmpty()) {
      return@withContext VercelRedeemKeyResult(ok = false, errorCode = "NO_CRED", errorMessage = "Gateway configuration missing.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_VIP_REDEEM|$ts|$nonce|$cleanDevId|$cleanKey|$apkCertSha256|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "redeem-vip-key")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", cleanDevId)
      put("deviceName", deviceName.take(120))
      put("vipKeyId", cleanKey)
      put("requestPass", cleanReqPass)
      put("apkCertSha256", apkCertSha256)
      if (isAdmin) {
        put("isAdmin", true)
        if (adminSecret.isNotBlank()) put("adminSecret", adminSecret.trim())
        if (sessionToken.isNotBlank()) put("sessionToken", sessionToken.trim())
      }
    }.toString()
    val client = buildPinnedClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=redeem-vip-key")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelRedeemKeyResult(ok = false, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid server response.")
        if (json.optBoolean("blocked", false)) {
          return@withContext VercelRedeemKeyResult(
            ok = false,
            deviceBlocked = true,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "DEVICE_BLOCKED",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "This device is blocked.",
          )
        }
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelRedeemKeyResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "VIP key activation failed (${resp.code})",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val outKeyId = json.optString("keyId", cleanKey)
        val expiresAtMs = json.optLong("expiresAtMs", 0L)
        val redeemedAtMs = json.optLong("redeemedAtMs", 0L)
        val durationHours = json.optLong("durationHours", 24L).coerceIn(1L, 720L)
        val vipVaultVer = json.optLong("vipVaultVersion", 0L)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(cleanHmac, "V5_VIP_REDEEM_RESP|$serverTs|$echoNonce|$cleanDevId|$outKeyId|$expiresAtMs")
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelRedeemKeyResult(ok = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        val capturedPins = if (parsePinsList(certPinsCsv).isEmpty()) extractPinsCsv(resp.handshake?.peerCertificates.orEmpty()) else ""
        VercelRedeemKeyResult(
          ok = true,
          keyId = outKeyId,
          redeemedAtMs = redeemedAtMs,
          expiresAtMs = expiresAtMs,
          durationHours = durationHours,
          vipVaultVersion = vipVaultVer,
          capturedPinsCsv = capturedPins,
        )
      }
    } catch (t: Throwable) {
      val detail = t.message?.takeIf { it.isNotBlank() }?.take(120) ?: t.javaClass.simpleName
      VercelRedeemKeyResult(ok = false, errorCode = "NETWORK_FAIL", errorMessage = "Network error ($detail)")
    }
  }

  suspend fun verifyVipKey(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    vipKeyId: String,
  ): VercelVerifyKeyResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    val cleanDevId = deviceId.trim().lowercase()
    val cleanKey = vipKeyId.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || cleanDevId.isEmpty() || cleanKey.isEmpty()) {
      return@withContext VercelVerifyKeyResult(ok = false, valid = false, errorCode = "NO_CRED", errorMessage = "Gateway config missing.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_VIP_CHK|$ts|$nonce|$cleanDevId|$cleanKey|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "verify-vip-key")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", cleanDevId)
      put("vipKeyId", cleanKey)
      put("requestPass", cleanReqPass)
    }.toString()
    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=verify-vip-key")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@withContext VercelVerifyKeyResult(ok = false, valid = false, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid response.")
        if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
          return@withContext VercelVerifyKeyResult(
            ok = false,
            valid = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "VIP verify failed (${resp.code})",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val valid = json.optBoolean("valid", false)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(cleanHmac, "V5_VIP_CHK_RESP|$serverTs|$echoNonce|$cleanDevId|$cleanKey|$valid")
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@withContext VercelVerifyKeyResult(ok = false, valid = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        VercelVerifyKeyResult(
          ok = true,
          valid = valid,
          blocked = json.optBoolean("blocked", false),
          errorCode = json.optString("code", "OK"),
          errorMessage = json.optString("error", ""),
          durationHours = json.optLong("durationHours", 24L),
          redeemedAtMs = json.optLong("redeemedAtMs", 0L),
          expiresAtMs = json.optLong("expiresAtMs", 0L),
        )
      }
    } catch (t: Throwable) {
      VercelVerifyKeyResult(ok = false, valid = false, errorCode = "NETWORK_FAIL", errorMessage = t.message.orEmpty())
    }
  }

  suspend fun checkAdminLockoutViaVercel(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
  ): VercelLockoutResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    val cleanDevId = deviceId.trim().lowercase()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || cleanDevId.isEmpty()) {
      return@withContext VercelLockoutResult(ok = false, errorCode = "NO_CRED", errorMessage = "Gateway config missing.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_LOCKOUT_CHK|$ts|$nonce|$cleanDevId|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "check-lockout")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", cleanDevId)
      put("requestPass", cleanReqPass)
    }.toString()
    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=check-lockout")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    return@withContext try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@use VercelLockoutResult(ok = false, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid response.")
        val gatewayRev = json.optInt("gatewayRev", 0)
        if (!resp.isSuccessful || !json.optBoolean("ok", false) || gatewayRev < REQUIRED_GATEWAY_REV) {
          return@use VercelLockoutResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Lockout check failed (${resp.code}).",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val attempts = json.optInt("failedAttempts", 0).coerceAtLeast(0)
        val locked = json.optBoolean("locked", false)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_LOCKOUT_RESP|$gatewayRev|$serverTs|$echoNonce|$cleanDevId|$attempts|$locked",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@use VercelLockoutResult(ok = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        VercelLockoutResult(
          ok = true,
          failedAttempts = attempts,
          locked = locked,
          reason = json.optString("reason", ""),
        )
      }
    } catch (t: Throwable) {
      VercelLockoutResult(ok = false, errorCode = "NETWORK_FAIL", errorMessage = t.message.orEmpty())
    }
  }

  suspend fun reportAdminLockoutViaVercel(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    reason: String,
  ): VercelLockoutResult = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    val cleanDevId = deviceId.trim().lowercase()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || cleanDevId.isEmpty()) {
      return@withContext VercelLockoutResult(ok = false, errorCode = "NO_CRED", errorMessage = "Gateway config missing.")
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_LOCKOUT_RPT|$ts|$nonce|$cleanDevId|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)
    val bodyJson = JSONObject().apply {
      put("op", "report-lockout")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", cleanDevId)
      put("deviceName", deviceName.take(120))
      put("reason", reason.take(200))
      put("requestPass", cleanReqPass)
    }.toString()
    val client = buildFastWatchdogClient(host, certPinsCsv)
    val request = Request.Builder()
      .url("$endpoint?op=report-lockout")
      .header("Content-Type", "application/json")
      .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
      .header("X-Ariyan-Ts", ts.toString())
      .header("X-Ariyan-Nonce", nonce)
      .header("X-Ariyan-Sig", sig)
      .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
      .build()
    return@withContext try {
      client.newCall(request).execute().use { resp ->
        val rawBody = resp.body?.string().orEmpty()
        val json = runCatching { JSONObject(rawBody) }.getOrNull()
          ?: return@use VercelLockoutResult(ok = false, errorCode = "HTTP_${resp.code}", errorMessage = "Invalid response.")
        val gatewayRev = json.optInt("gatewayRev", 0)
        if (!resp.isSuccessful || !json.optBoolean("ok", false) || gatewayRev < REQUIRED_GATEWAY_REV) {
          return@use VercelLockoutResult(
            ok = false,
            errorCode = json.optString("code").takeIf { it.isNotBlank() } ?: "HTTP_${resp.code}",
            errorMessage = json.optString("error").takeIf { it.isNotBlank() } ?: "Lockout report failed (${resp.code}).",
          )
        }
        val echoNonce = json.optString("nonce")
        val serverTs = json.optLong("serverTs", 0L)
        val attempts = json.optInt("failedAttempts", 0).coerceAtLeast(0)
        val locked = json.optBoolean("locked", false)
        val respSig = json.optString("sig")
        val expectedSig = hmacSha256Hex(
          cleanHmac,
          "V5_LOCKOUT_RESP|$gatewayRev|$serverTs|$echoNonce|$cleanDevId|$attempts|$locked",
        )
        if (echoNonce != nonce || !constantTimeEquals(respSig, expectedSig)) {
          return@use VercelLockoutResult(ok = false, errorCode = "SIG_MISMATCH", errorMessage = "Signature mismatch.")
        }
        VercelLockoutResult(
          ok = true,
          failedAttempts = attempts,
          locked = locked,
          reason = json.optString("reason", ""),
        )
      }
    } catch (t: Throwable) {
      VercelLockoutResult(ok = false, errorCode = "NETWORK_FAIL", errorMessage = t.message.orEmpty())
    }
  }

  suspend fun reportCrackAttempt(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    deviceId: String,
    deviceName: String,
    reason: String,
    apkCertSha256: String,
    appVersion: String,
  ): Boolean = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanReqPass.isEmpty() || deviceId.isBlank()) {
      return@withContext false
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val canonical = "V5_CRACK_REPORT|$ts|$nonce|$deviceId|$cleanReqPass"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val bodyJson = JSONObject().apply {
      put("op", "report-crack")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("deviceId", deviceId)
      put("deviceName", deviceName.take(120))
      put("reason", reason.take(200))
      put("apkCertSha256", apkCertSha256)
      put("appVersion", appVersion.take(24))
      put("requestPass", cleanReqPass)
    }.toString()

    return@withContext try {
      val client = buildFastWatchdogClient(host, certPinsCsv)
      val request = Request.Builder()
        .url("$endpoint?op=report-crack")
        .header("Content-Type", "application/json")
        .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
        .header("X-Ariyan-Ts", ts.toString())
        .header("X-Ariyan-Nonce", nonce)
        .header("X-Ariyan-Sig", sig)
        .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
        .build()
      client.newCall(request).execute().use { it.isSuccessful }
    } catch (_: Throwable) {
      false
    }
  }

  suspend fun pushFullAdminConfig(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    config: GlobalAppConfigRecord,
    post: VipFreePostRecord? = null,
  ): Boolean = withContext(Dispatchers.IO) {
    val endpoint = normalizeVercelEndpoint(rawUrl)
    val cleanHmac = hmacSecret.trim()
    val cleanAdmin = adminSecret.trim()
    if (endpoint.isBlank() || cleanHmac.length < 16 || cleanAdmin.length < 12) {
      return@withContext false
    }
    val host = extractHost(endpoint)
    val ts = System.currentTimeMillis()
    val nonce = generateNonceHex()
    val adminDigest = sha256Hex("ARIYAN_V5_ADMIN|$cleanAdmin")
    val canonical = "V5_PUSH_CFG|$ts|$nonce|$adminDigest"
    val sig = hmacSha256Hex(cleanHmac, canonical)

    val cfgJson = JSONObject().apply {
      put("maintenanceMode", config.maintenanceMode)
      put("maintenanceMessage", config.maintenanceMessage.trim().take(200))
      put("vipOnlyLaunch", config.vipOnlyLaunch)
      put("terminalInputLocked", config.terminalInputLocked)
      put("blockNewRedemptions", config.blockNewRedemptions)
      put("allowDismissUpdate", config.allowDismissUpdate)
      put("forceUpdateTitle", config.forceUpdateTitle.trim().take(80))
      put("announcement", config.announcement.trim().take(300))
      put("bannerAccent", config.bannerAccent.trim().uppercase().ifBlank { "GOLD" })
      put("notifEnabled", config.notifEnabled)
      put("notifTitle", config.notifTitle.trim().take(100))
      put("notifMessage", config.notifMessage.trim().take(400))
      put("notifAccent", config.notifAccent.trim().uppercase().ifBlank { "CYAN" })
      put("groupJoinEnabled", config.groupJoinEnabled)
      put("groupJoinTitle", config.groupJoinTitle.trim().ifBlank { "Join Official Group" }.take(60))
      put("groupJoinMessage", config.groupJoinMessage.trim().take(240))
      put("groupJoinUrl", config.groupJoinUrl.trim().take(500))
      put("forceUpdateUrl", config.forceUpdateUrl.trim().take(500))
      put("supportUrl", config.supportUrl.trim().take(500))
      put("channelUrl", config.channelUrl.trim().take(500))
      put("appTitleOverride", config.appTitleOverride.trim().take(40))
      put("appSubtitleOverride", config.appSubtitleOverride.trim().take(60))
      put("terminalFontSizeSp", config.terminalFontSizeSp.coerceIn(8, 16))
      put("maxTerminalLines", config.maxTerminalLines.coerceIn(60, 2000))
      put("autoClearTopLogs", config.autoClearTopLogs)
      put("terminalLineSpacing", config.terminalLineSpacing)
      put("showLineNumbers", config.showLineNumbers)
      put("terminalWordWrap", config.terminalWordWrap)
      put("showCopyLogBtn", config.showCopyLogBtn)
      put("confirmDeleteAccount", config.confirmDeleteAccount)
      put("lightingMode", config.lightingMode)
      put("vipWingsEnabled", config.vipWingsEnabled)
      put("vipWelcomeNote", config.vipWelcomeNote.trim().take(160))
      put("macro1Label", config.macro1Label.trim().ifBlank { "Input 1" }.take(24))
      put("macro1Command", config.macro1Command.trim().ifBlank { "1" }.take(64))
      put("macro2Label", config.macro2Label.trim().ifBlank { "Input 2" }.take(24))
      put("macro2Command", config.macro2Command.trim().ifBlank { "2" }.take(64))
      put("showLiveCounter", config.showLiveCounter)
      put("allowFloatingWindow", config.allowFloatingWindow)
      put("showQuickMacros", config.showQuickMacros)
      put("showDeleteAccountBtn", config.showDeleteAccountBtn)
      put("autoScrollTerminal", config.autoScrollTerminal)
      put("autoClearOnRestart", config.autoClearOnRestart)
      put("compactHeaderMode", config.compactHeaderMode)
      put("pinnedCertHashes", config.pinnedCertHashes)
      put("freeVaultVersion", config.freeVaultVersion)
      put("vipVaultVersion", config.vipVaultVersion)
      put("minAppVersionCode", config.minAppVersionCode.coerceAtLeast(MIN_SUPPORTED_VERSION_CODE))
    }

    val bodyJson = JSONObject().apply {
      put("op", "push-config")
      put("ts", ts)
      put("nonce", nonce)
      put("versionCode", MIN_SUPPORTED_VERSION_CODE)
      put("adminDigest", adminDigest)
      put("notifEnabled", config.notifEnabled)
      put("notifTitle", config.notifTitle.trim().take(100))
      put("notifMessage", config.notifMessage.trim().take(400))
      put("notifAccent", config.notifAccent.trim().uppercase().ifBlank { "CYAN" })
      put("config", cfgJson)
      if (post != null) {
        put(
          "post",
          JSONObject().apply {
            put("enabled", post.enabled)
            put("title", post.title.trim().ifBlank { "vip key free" }.take(100))
            put("content", post.content.trim().take(1000))
            put("linkUrl", post.linkUrl.trim().take(500))
          },
        )
      }
    }.toString()

    return@withContext try {
      val client = buildPinnedClient(host, certPinsCsv)
      val request = Request.Builder()
        .url("$endpoint?op=push-config")
        .header("Content-Type", "application/json")
        .header("X-Ariyan-Version", MIN_SUPPORTED_VERSION_CODE.toString())
        .header("X-Ariyan-Ts", ts.toString())
        .header("X-Ariyan-Nonce", nonce)
        .header("X-Ariyan-Sig", sig)
        .post(bodyJson.toRequestBody(JSON_MEDIA_TYPE))
        .build()
      client.newCall(request).execute().use { it.isSuccessful }
    } catch (_: Throwable) {
      false
    }
  }

  suspend fun pushRemoteNotificationConfig(
    rawUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    adminSecret: String,
    notifEnabled: Boolean,
    notifTitle: String,
    notifMessage: String,
    notifAccent: String,
  ): Boolean {
    return pushFullAdminConfig(
      rawUrl = rawUrl,
      certPinsCsv = certPinsCsv,
      hmacSecret = hmacSecret,
      adminSecret = adminSecret,
      config = GlobalAppConfigRecord(
        notifEnabled = notifEnabled,
        notifTitle = notifTitle,
        notifMessage = notifMessage,
        notifAccent = notifAccent,
      ),
      post = null,
    )
  }
}
