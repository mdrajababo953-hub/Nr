package com.example.firebase

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import com.example.BuildConfig
import com.example.R
import com.example.network.NetworkRouteSettings
import com.example.network.VercelApiClient
import com.example.network.VercelNotifPayload
import com.example.network.VercelPanelTelemetry
import com.example.python.IntegrityGuard
import com.example.python.RuntimeVault
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Date
import kotlin.math.abs
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

sealed class VipActivationFailure(message: String) : Exception(message) {
  class InvalidFormat(msg: String) : VipActivationFailure(msg)
  class KeyNotFound(msg: String) : VipActivationFailure(msg)
  class KeyDisabled(msg: String) : VipActivationFailure(msg)
  class KeyLimitReached(msg: String) : VipActivationFailure(msg)
  class KeyExpired(msg: String) : VipActivationFailure(msg)
}

class AdminSessionExpiredException(message: String) : IllegalStateException(message)

class VipAndPresenceRepository(context: Context) {

  private val appContext: Context = context.applicationContext
  private val random = SecureRandom()
  private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
  private val vaultStore = LocalVipVaultStore(appContext)

  @Volatile
  private var cachedOnlineSession: AdminSessionHandle? = loadPersistedSession()

  @Volatile
  private var latestVaultSecretsStatus: AdminVaultSecretsStatus? = null

  private fun isValidAdminToken(token: String): Boolean {
    val clean = token.trim()
    val dot = clean.indexOf('.')
    val isSignedPayloadToken = dot >= 16 &&
      dot < clean.length - 64 &&
      HEX64_REGEX.matches(clean.substring(dot + 1).lowercase())
    return isSignedPayloadToken ||
      (clean.startsWith("V5_ADM_TOK|") && clean.length >= 24) ||
      HEX64_REGEX.matches(clean.lowercase())
  }

  private fun loadPersistedSession(): AdminSessionHandle? {
    val sid = prefs.getString(KEY_SESSION_ID, "").orEmpty().trim()
    val token = prefs.getString(KEY_LIST_TOKEN, "").orEmpty().trim()
    val email = prefs.getString(KEY_ADMIN_EMAIL, "").orEmpty().trim().lowercase()
    val ver = prefs.getInt(KEY_PASS_VERSION, 1)
    return if (
      sid.isNotBlank() &&
      isValidAdminToken(token) &&
      email.isNotBlank() &&
      RuntimeVault.isAdminEmailDigestValid(email)
    ) {
      AdminSessionHandle(sessionId = sid, listToken = token, adminEmail = email, passwordVersion = ver)
    } else {
      null
    }
  }

  private fun persistOnlineSession(handle: AdminSessionHandle?) {
    cachedOnlineSession = handle
    if (handle == null) {
      prefs.edit()
        .remove(KEY_SESSION_ID)
        .remove(KEY_LIST_TOKEN)
        .remove(KEY_ADMIN_EMAIL)
        .remove(KEY_PASS_VERSION)
        .apply()
    } else {
      prefs.edit()
        .putString(KEY_SESSION_ID, handle.sessionId)
        .putString(KEY_LIST_TOKEN, handle.listToken)
        .putString(KEY_ADMIN_EMAIL, handle.adminEmail)
        .putInt(KEY_PASS_VERSION, handle.passwordVersion)
        .apply()
    }
  }

  fun currentOnlineSession(): AdminSessionHandle? = cachedOnlineSession

  private fun sha256Hex(input: String): String {
    val bytes = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
    return bytes.joinToString("") { "%02x".format(it) }
  }

  @SuppressLint("HardwareIds")
  fun computeDeviceShieldId(context: Context): String =
    Companion.computePersistentDeviceShieldId(context)

  fun computeReadableDeviceName(): String {
    val manufacturer = Build.MANUFACTURER.orEmpty().trim()
    val model = Build.MODEL.orEmpty().trim()
    val base = when {
      manufacturer.isEmpty() -> model
      model.isEmpty() -> manufacturer
      model.startsWith(manufacturer, ignoreCase = true) -> model
      else -> "${
        manufacturer.replaceFirstChar {
          if (it.isLowerCase()) it.titlecase() else it.toString()
        }
      } $model"
    }.ifBlank { "Android Device" }
    val osVersion = Build.VERSION.RELEASE.orEmpty().trim()
    return (if (osVersion.isNotBlank()) "$base (Android $osVersion)" else base).take(120)
  }

  private fun resolvedAdminEmail(): String = RuntimeVault.resolveAdminEmail(appContext)

  fun saveCustomVercelEndpointBeforeLogin(rawUrl: String): Boolean {
    val trimmed = rawUrl.trim()
    if (trimmed.isEmpty()) return false
    val normalized = VercelApiClient.normalizeVercelEndpoint(trimmed)
    if (normalized.isBlank()) return false
    val (prevArmedUrl, prevPins) = vaultStore.loadArmedVercelEndpoint()
    val keepPins = if (prevArmedUrl.trim() == normalized) prevPins else ""
    vaultStore.saveArmedVercelEndpoint(normalized, keepPins)
    val curCfg = vaultStore.loadCachedGlobalConfig()
    if (curCfg.vercelApiUrl.trim() != normalized) {
      vaultStore.saveGlobalConfig(
        curCfg.copy(
          vercelApiUrl = normalized,
          vercelCertPins = keepPins,
        ),
      )
    }
    return true
  }

  suspend fun checkIsGoogleAdmin(): Boolean = false

  suspend fun verifyOnlineAdminSessionValid(): Boolean {
    val session = cachedOnlineSession ?: return false
    if (!isValidAdminToken(session.listToken) || session.adminEmail.isBlank()) {
      persistOnlineSession(null)
      return false
    }
    val creds = resolveClientGatewayCreds() ?: return true
    val res = VercelApiClient.verifyAdminSession(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      sessionToken = session.listToken,
    )
    if (res.valid) {
      val nextEmail = res.adminEmail.ifBlank { session.adminEmail }
      val nextVer = if (res.passwordVersion > 0) res.passwordVersion else session.passwordVersion
      if (nextEmail != session.adminEmail || nextVer != session.passwordVersion) {
        persistOnlineSession(
          session.copy(
            adminEmail = nextEmail,
            passwordVersion = nextVer,
          ),
        )
      }
      return true
    }
    val explicitInvalid = res.httpCode in listOf(401, 403) ||
      res.errorCode in setOf(
        "INVALID_SESSION",
        "SESSION_EXPIRED",
        "BAD_SIG",
        "PASSWORD_CHANGED",
        "NOT_ADMIN_EMAIL",
      )
    if (explicitInvalid) {
      persistOnlineSession(null)
      return false
    }
    // Keep session across transient network or 5xx cold-start errors.
    return true
  }

  suspend fun checkIsAdmin(): Boolean = verifyOnlineAdminSessionValid()

  fun currentAdminEmail(): String = cachedOnlineSession?.adminEmail.orEmpty()

  fun getLocalAdminLockoutStatus(): AdminLockoutStatus {
    val attempts = prefs.getInt(KEY_LOCKOUT_ATTEMPTS, 0).coerceAtLeast(0)
    val locked = prefs.getBoolean(KEY_LOCKOUT_BLOCKED, false) || attempts >= MAX_ADMIN_LOGIN_ATTEMPTS
    val reason = prefs.getString(KEY_LOCKOUT_REASON, "").orEmpty()
    return AdminLockoutStatus(failedAttempts = attempts, locked = locked, reason = reason)
  }

  private fun saveLocalAdminLockout(status: AdminLockoutStatus) {
    prefs.edit()
      .putInt(KEY_LOCKOUT_ATTEMPTS, status.failedAttempts.coerceIn(0, 50))
      .putBoolean(KEY_LOCKOUT_BLOCKED, status.locked || status.failedAttempts >= MAX_ADMIN_LOGIN_ATTEMPTS)
      .putString(KEY_LOCKOUT_REASON, status.reason.take(200))
      .apply()
  }

  private fun loadLocalAlertIdSet(key: String): Set<String> =
    prefs.getStringSet(key, emptySet())?.toSet().orEmpty()

  private fun addLocalAlertId(key: String, alertId: String) {
    val clean = alertId.trim()
    if (clean.isEmpty()) return
    val next = loadLocalAlertIdSet(key).toMutableSet().apply { add(clean) }
    prefs.edit().putStringSet(key, next).apply()
  }

  suspend fun syncAndCheckAdminLockoutStatus(deviceId: String): AdminLockoutStatus {
    val local = getLocalAdminLockoutStatus()
    if (!HEX64_REGEX.matches(deviceId)) return local
    val creds = resolveClientGatewayCreds() ?: return local
    val vRes = VercelApiClient.checkAdminLockoutViaVercel(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
    )
    if (vRes.ok) {
      if (!vRes.locked && vRes.failedAttempts == 0 && vRes.reason == "Unlocked by Admin") {
        val unlocked = AdminLockoutStatus(failedAttempts = 0, locked = false, reason = "")
        saveLocalAdminLockout(unlocked)
        return unlocked
      }
      if (vRes.locked || vRes.failedAttempts > 0) {
        val mergedAttempts = maxOf(local.failedAttempts, vRes.failedAttempts)
        val mergedLocked = local.locked || vRes.locked || mergedAttempts >= MAX_ADMIN_LOGIN_ATTEMPTS
        val merged = AdminLockoutStatus(
          failedAttempts = mergedAttempts,
          locked = mergedLocked,
          reason = vRes.reason.ifBlank { local.reason },
        )
        saveLocalAdminLockout(merged)
        return merged
      }
    }
    return local
  }

  suspend fun recordFailedAdminLoginAttempt(
    deviceId: String,
    deviceName: String,
    reason: String,
  ): AdminLockoutStatus {
    val current = getLocalAdminLockoutStatus()
    val nextAttempts = (current.failedAttempts + 1).coerceAtMost(50)
    val lockedNow = current.locked || nextAttempts >= MAX_ADMIN_LOGIN_ATTEMPTS
    val fullReason = if (lockedNow) {
      "Permanently blocked after $nextAttempts failed Admin login attempts ($reason)"
    } else {
      reason
    }
    val localNext = AdminLockoutStatus(
      failedAttempts = nextAttempts,
      locked = lockedNow,
      reason = fullReason.take(200),
    )
    saveLocalAdminLockout(localNext)
    if (!HEX64_REGEX.matches(deviceId)) return localNext

    val creds = resolveClientGatewayCreds() ?: return localNext
    val vRes = VercelApiClient.reportAdminLockoutViaVercel(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      reason = fullReason,
    )
    if (vRes.ok) {
      val mergedAttempts = maxOf(localNext.failedAttempts, vRes.failedAttempts)
      val mergedLocked = localNext.locked || vRes.locked || mergedAttempts >= MAX_ADMIN_LOGIN_ATTEMPTS
      val merged = AdminLockoutStatus(
        failedAttempts = mergedAttempts,
        locked = mergedLocked,
        reason = vRes.reason.ifBlank { localNext.reason },
      )
      saveLocalAdminLockout(merged)
      return merged
    }
    return localNext
  }

  suspend fun unlockAdminLockout(targetDeviceId: String, targetDeviceName: String): Result<Unit> {
    if (!HEX64_REGEX.matches(targetDeviceId)) {
      return Result.failure(IllegalArgumentException("Invalid device ID"))
    }
    if (targetDeviceId == computeDeviceShieldId(appContext)) {
      saveLocalAdminLockout(AdminLockoutStatus(failedAttempts = 0, locked = false, reason = ""))
    }
    val data = JSONObject().apply {
      put("deviceId", targetDeviceId)
      put("deviceName", targetDeviceName.ifBlank { "Android Device" })
    }
    return executePanelAction("unlock-lockout", data).map { }
  }

  suspend fun signInAdminWithOnlineCredentials(
    rawEmail: String,
    rawPassword: String,
    deviceId: String,
    deviceName: String,
  ): AdminOnlineLoginOutcome {
    if (!IntegrityGuard.verifyOrExit(appContext)) {
      return AdminOnlineLoginOutcome.NetworkOrConfigError("App signature integrity check failed.")
    }
    val lockStatus = syncAndCheckAdminLockoutStatus(deviceId)
    if (lockStatus.locked) {
      return AdminOnlineLoginOutcome.DeviceLocked(
        message = "This device is permanently blocked from Admin login after $MAX_ADMIN_LOGIN_ATTEMPTS failed attempts.",
        attempts = lockStatus.failedAttempts,
      )
    }

    val emailLower = rawEmail.trim().lowercase()
    if (emailLower.isEmpty() || !emailLower.contains("@")) {
      return AdminOnlineLoginOutcome.WrongPassword(
        "Please enter a valid Admin email address.",
        lockStatus.failedAttempts,
        false,
      )
    }
    if (rawPassword.isEmpty()) {
      return AdminOnlineLoginOutcome.WrongPassword(
        "Please enter your Admin login password.",
        lockStatus.failedAttempts,
        false,
      )
    }

    val expectedAdmin = resolvedAdminEmail()
    if (expectedAdmin.isNotBlank() && !emailLower.equals(expectedAdmin, ignoreCase = true)) {
      val nextLock = recordFailedAdminLoginAttempt(
        deviceId = deviceId,
        deviceName = deviceName,
        reason = "Unauthorized email entered: $emailLower",
      )
      return AdminOnlineLoginOutcome.NotAdminEmail(
        email = emailLower,
        attempts = nextLock.failedAttempts,
        locked = nextLock.locked,
      )
    }

    val creds = resolveClientGatewayCreds()
      ?: return AdminOnlineLoginOutcome.NetworkOrConfigError(
        "Vercel Gateway URL is not configured. Enter your Vercel URL (e.g. https://your-app.vercel.app/api/v5) and try again.",
      )

    val loginRes = VercelApiClient.adminLogin(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      deviceId = deviceId,
      deviceName = deviceName,
      email = emailLower,
      password = rawPassword,
    )

    if (loginRes.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, loginRes.capturedPinsCsv)
      val curCfg = vaultStore.loadCachedGlobalConfig()
      vaultStore.saveGlobalConfig(
        curCfg.copy(
          vercelApiUrl = creds.url,
          vercelCertPins = loginRes.capturedPinsCsv,
          vercelHmacKey = creds.hmac,
          vercelRequestPass = creds.reqPass,
        ),
      )
    }

    if (loginRes.ok && isValidAdminToken(loginRes.sessionToken)) {
      val resolvedEmail = loginRes.adminEmail.ifBlank { emailLower }
      val handle = AdminSessionHandle(
        sessionId = sha256Hex(loginRes.sessionToken),
        listToken = loginRes.sessionToken,
        adminEmail = resolvedEmail,
        passwordVersion = loginRes.passwordVersion.coerceAtLeast(1),
      )
      persistOnlineSession(handle)
      saveLocalAdminLockout(AdminLockoutStatus(failedAttempts = 0, locked = false, reason = ""))
      val curCfg = vaultStore.loadCachedGlobalConfig()
      if (curCfg.vercelApiUrl.isBlank()) {
        vaultStore.saveGlobalConfig(
          curCfg.copy(
            vercelApiUrl = creds.url,
            vercelCertPins = loginRes.capturedPinsCsv.ifBlank { curCfg.vercelCertPins },
            vercelHmacKey = creds.hmac,
            vercelRequestPass = creds.reqPass,
          ),
        )
      }
      return AdminOnlineLoginOutcome.Success(handle)
    }

    if (loginRes.locked || loginRes.errorCode == "DEVICE_LOCKED") {
      val attempts = maxOf(loginRes.failedAttempts, MAX_ADMIN_LOGIN_ATTEMPTS)
      val lockedStatus = AdminLockoutStatus(
        failedAttempts = attempts,
        locked = true,
        reason = loginRes.errorMessage.ifBlank { "Device permanently blocked after failed attempts." },
      )
      saveLocalAdminLockout(lockedStatus)
      return AdminOnlineLoginOutcome.DeviceLocked(lockedStatus.reason, attempts)
    }

    if (loginRes.errorCode == "NOT_ADMIN_EMAIL") {
      val nextLock = AdminLockoutStatus(
        failedAttempts = maxOf(lockStatus.failedAttempts + 1, loginRes.failedAttempts),
        locked = loginRes.locked,
        reason = "Unauthorized email attempt",
      )
      saveLocalAdminLockout(nextLock)
      return AdminOnlineLoginOutcome.NotAdminEmail(
        email = emailLower,
        attempts = nextLock.failedAttempts,
        locked = nextLock.locked,
      )
    }

    if (loginRes.errorCode == "WRONG_PASSWORD") {
      val nextAttempts = maxOf(lockStatus.failedAttempts + 1, loginRes.failedAttempts)
      val lockedNow = loginRes.locked || nextAttempts >= MAX_ADMIN_LOGIN_ATTEMPTS
      val msg = if (lockedNow) {
        "Device permanently blocked after $nextAttempts failed attempts."
      } else {
        val rem = (MAX_ADMIN_LOGIN_ATTEMPTS - nextAttempts).coerceAtLeast(1)
        "Wrong Admin password. ($rem attempts remaining before permanent block)"
      }
      saveLocalAdminLockout(AdminLockoutStatus(nextAttempts, lockedNow, msg))
      return AdminOnlineLoginOutcome.WrongPassword(msg, nextAttempts, lockedNow)
    }

    if (loginRes.errorCode == "WEAK_PASSWORD") {
      return AdminOnlineLoginOutcome.WrongPassword(
        loginRes.errorMessage.ifBlank { "Password must be at least 6 characters." },
        lockStatus.failedAttempts,
        false,
      )
    }

    return AdminOnlineLoginOutcome.NetworkOrConfigError(
      loginRes.errorMessage.ifBlank { "Failed to authenticate with Vercel backend." },
    )
  }

  suspend fun signOutOnlineAdminSession() {
    persistOnlineSession(null)
  }

  suspend fun changeAdminOnlinePassword(
    currentPassword: String,
    newPassword: String,
    @Suppress("UNUSED_PARAMETER") deviceId: String,
    @Suppress("UNUSED_PARAMETER") deviceName: String,
  ): Result<Unit> {
    if (newPassword.length < 6) {
      return Result.failure(IllegalArgumentException("Password must be at least 6 characters."))
    }
    val session = cachedOnlineSession
    val creds = resolveClientGatewayCreds()
    if (creds != null && session != null && session.listToken.isNotBlank()) {
      val res = VercelApiClient.changeAdminPassword(
        rawUrl = creds.url,
        certPinsCsv = creds.pins,
        hmacSecret = creds.hmac,
        sessionToken = session.listToken,
        currentPassword = currentPassword,
        newPassword = newPassword,
      )
      if (res.ok && isValidAdminToken(res.sessionToken)) {
        persistOnlineSession(
          AdminSessionHandle(
            sessionId = sha256Hex(res.sessionToken),
            listToken = res.sessionToken,
            adminEmail = res.adminEmail.ifBlank { session.adminEmail },
            passwordVersion = res.passwordVersion.coerceAtLeast(session.passwordVersion + 1),
          ),
        )
        return Result.success(Unit)
      }
      if (res.errorCode in listOf("WRONG_PASSWORD", "WEAK_PASSWORD", "INVALID_SESSION", "BAD_SIG")) {
        return Result.failure(IllegalStateException(res.errorMessage.ifBlank { "Password update rejected." }))
      }
    }

    val data = JSONObject().apply {
      put("currentPassword", currentPassword)
      put("newPassword", newPassword)
    }
    val actRes = executePanelAction("change-admin-password", data)
    return actRes.map { res ->
      val nextTok = res.rawJson?.optString("sessionToken").orEmpty().trim()
      val nextVer = res.rawJson?.optInt("passwordVersion", (session?.passwordVersion ?: 1) + 1)
        ?: ((session?.passwordVersion ?: 1) + 1)
      if (isValidAdminToken(nextTok)) {
        persistOnlineSession(
          AdminSessionHandle(
            sessionId = sha256Hex(nextTok),
            listToken = nextTok,
            adminEmail = session?.adminEmail ?: resolvedAdminEmail(),
            passwordVersion = nextVer,
          ),
        )
      }
      Unit
    }
  }

  fun loadCachedGlobalConfig(): GlobalAppConfigRecord = vaultStore.loadCachedGlobalConfig()

  fun loadCachedVipFreePost(): VipFreePostRecord = vaultStore.loadCachedVipFreePost()

  fun loadDismissedNotifSignature(): String? = vaultStore.loadDismissedNotifSignature()

  fun saveDismissedNotifSignature(signature: String) = vaultStore.saveDismissedNotifSignature(signature)

  fun applySyncedRemoteNotif(notif: VercelNotifPayload?): GlobalAppConfigRecord? {
    if (notif == null) return null
    val cur = vaultStore.loadCachedGlobalConfig()
    if (
      cur.notifEnabled == notif.enabled &&
      cur.notifTitle == notif.title &&
      cur.notifMessage == notif.message &&
      cur.notifAccent == notif.accent
    ) {
      return cur
    }
    val updated = cur.copy(
      notifEnabled = notif.enabled,
      notifTitle = notif.title,
      notifMessage = notif.message,
      notifAccent = notif.accent.ifBlank { "CYAN" },
    )
    vaultStore.saveGlobalConfig(updated)
    return updated
  }

  fun applySyncedAppBundle(
    remoteConfig: GlobalAppConfigRecord?,
    remotePost: VipFreePostRecord?,
  ): Boolean {
    var changed = false
    if (remoteConfig != null) {
      val local = vaultStore.loadCachedGlobalConfig()
      val merged = remoteConfig.copy(
        vercelApiUrl = remoteConfig.vercelApiUrl.ifBlank { local.vercelApiUrl },
        vercelCertPins = remoteConfig.vercelCertPins.ifBlank { local.vercelCertPins },
        vercelHmacKey = remoteConfig.vercelHmacKey.ifBlank { local.vercelHmacKey },
        vercelRequestPass = remoteConfig.vercelRequestPass.ifBlank { local.vercelRequestPass },
      )
      if (merged != local) {
        vaultStore.saveGlobalConfig(merged)
        changed = true
      }
    }
    if (remotePost != null) {
      val localPost = vaultStore.loadCachedVipFreePost()
      if (remotePost != localPost) {
        vaultStore.saveVipFreePost(remotePost)
        changed = true
      }
    }
    return changed
  }

  fun loadCurrentLocalVipAccess(
    deviceId: String,
    deviceName: String,
    isAdminKnown: Boolean? = null,
    isGoogleAdminKnown: Boolean? = null,
  ): VipAccessState {
    val isOnlineAdmin = cachedOnlineSession != null
    val isAdmin = isAdminKnown ?: isOnlineAdmin
    val isGoogleAdmin = isGoogleAdminKnown ?: false
    val grant = vaultStore.loadValidVipGrant(deviceId)
    val (blockedCached, blockReason) = vaultStore.loadCachedBlockedStatus()
    val effectiveBlocked = blockedCached && !isAdmin
    val adminEmail = currentAdminEmail()
    if (grant == null) {
      return VipAccessState(
        vipActive = false,
        isAdmin = isAdmin,
        isGoogleAdmin = isGoogleAdmin,
        adminEmail = adminEmail,
        deviceShieldId = deviceId,
        deviceName = deviceName,
        isBlocked = effectiveBlocked,
        blockReason = if (effectiveBlocked) blockReason else "",
      )
    }
    val remaining = computeRemainingSeconds(grant)
    if (remaining <= 0L) {
      vaultStore.clearVipGrant()
      return VipAccessState(
        vipActive = false,
        isAdmin = isAdmin,
        isGoogleAdmin = isGoogleAdmin,
        adminEmail = adminEmail,
        deviceShieldId = deviceId,
        deviceName = deviceName,
        isBlocked = effectiveBlocked,
        blockReason = if (effectiveBlocked) blockReason else "",
      )
    }
    val offset = grant.serverClockOffsetMs
    val totalSec = grant.totalDurationSeconds
    return VipAccessState(
      vipActive = true,
      activeKey = grant.keyId,
      expiresAtServerMs = grant.expiresAtMs,
      remainingSeconds = remaining,
      totalDurationSeconds = totalSec,
      isAdmin = isAdmin,
      isGoogleAdmin = isGoogleAdmin,
      adminEmail = adminEmail,
      deviceShieldId = deviceId,
      deviceName = deviceName,
      isBlocked = effectiveBlocked,
      blockReason = if (effectiveBlocked) blockReason else "",
      serverClockOffsetMs = offset,
      anchorServerMs = grant.anchorServerMs,
      anchorElapsedMs = grant.anchorElapsedMs,
      vipSlotToken = "",
      vipVaultVersion = vaultStore.loadCachedGlobalConfig().vipVaultVersion,
    )
  }

  private fun computeRemainingSeconds(grant: SignedVipGrant): Long {
    val wallOffset = grant.serverClockOffsetMs
    val estByWall = System.currentTimeMillis() + wallOffset
    val nowElapsed = SystemClock.elapsedRealtime()
    val estByMono = if (nowElapsed >= grant.anchorElapsedMs && grant.anchorElapsedMs > 0L) {
      grant.anchorServerMs + (nowElapsed - grant.anchorElapsedMs)
    } else {
      0L
    }
    val nowEst = maxOf(estByWall, estByMono)
    val remSec = ((grant.expiresAtMs - nowEst) / 1000L).coerceAtLeast(0L)
    val maxSec = LocalVipVaultStore.MAX_VIP_HOURS * 3600L + 120L
    return if (remSec > maxSec) 0L else remSec
  }

  suspend fun fetchGlobalConfigOnce(force: Boolean = false): GlobalAppConfigRecord {
    val cached = vaultStore.loadCachedGlobalConfig()
    if (!force && vaultStore.isConfigCacheFresh()) {
      return cached
    }
    val syncOutcome = syncNormalUserViaVercel(
      isVip = vaultStore.loadValidVipGrant(computeDeviceShieldId(appContext)) != null,
      activeKey = vaultStore.loadValidVipGrant(computeDeviceShieldId(appContext))?.keyId.orEmpty(),
      deviceId = computeDeviceShieldId(appContext),
      deviceName = computeReadableDeviceName(),
    )
    return syncOutcome.config ?: vaultStore.loadCachedGlobalConfig()
  }

  suspend fun fetchVipFreePostOnce(force: Boolean = false): VipFreePostRecord {
    val cached = vaultStore.loadCachedVipFreePost()
    if (!force && vaultStore.isPostCacheFresh()) {
      return cached
    }
    val syncOutcome = syncNormalUserViaVercel(
      isVip = false,
      activeKey = "",
      deviceId = computeDeviceShieldId(appContext),
      deviceName = computeReadableDeviceName(),
    )
    return syncOutcome.post ?: vaultStore.loadCachedVipFreePost()
  }

  suspend fun checkBlockedDeviceRecordOnce(
    deviceId: String,
    force: Boolean = true,
  ): BlockedDeviceRecord? {
    val (cachedBlocked, cachedReason) = vaultStore.loadCachedBlockedStatus()
    if (!force && vaultStore.isBlockedCacheFresh()) {
      return if (cachedBlocked) {
        BlockedDeviceRecord(
          id = deviceId,
          deviceId = deviceId,
          blocked = true,
          reason = cachedReason,
        )
      } else {
        null
      }
    }
    val syncOutcome = syncNormalUserViaVercel(
      isVip = false,
      activeKey = "",
      deviceId = deviceId,
      deviceName = computeReadableDeviceName(),
    )
    if (syncOutcome.ok && syncOutcome.blocked) {
      return BlockedDeviceRecord(
        id = deviceId,
        deviceId = deviceId,
        blocked = true,
        reason = syncOutcome.blockReason,
        source = if (syncOutcome.blockReason.contains("tamper", ignoreCase = true) ||
          syncOutcome.blockReason.contains("crack", ignoreCase = true)
        ) {
          "TAMPER_SHIELD"
        } else {
          "ADMIN"
        },
      )
    }
    if (syncOutcome.ok && !syncOutcome.blocked) {
      return null
    }
    val (latestBlocked, latestReason) = vaultStore.loadCachedBlockedStatus()
    return if (latestBlocked) {
      BlockedDeviceRecord(id = deviceId, deviceId = deviceId, blocked = true, reason = latestReason)
    } else {
      null
    }
  }

  suspend fun checkBlockedStatusOnce(deviceId: String, force: Boolean = true): Pair<Boolean, String> {
    val rec = checkBlockedDeviceRecordOnce(deviceId, force = force)
    return if (rec?.blocked == true) {
      true to rec.reason.ifBlank { "This device is blocked by Admin." }
    } else {
      false to ""
    }
  }

  private data class ClientGatewayCreds(
    val url: String,
    val pins: String,
    val hmac: String,
    val reqPass: String,
  )

  private data class AdminActionAuthContext(
    val url: String,
    val pins: String,
    val adminSecret: String,
    val sessionToken: String,
    val hmac: String,
    val reqPass: String,
  )

  private fun resolveClientGatewayCreds(cfg: GlobalAppConfigRecord = loadCachedGlobalConfig()): ClientGatewayCreds? {
    val effectiveUrl = resolveEffectiveVercelEndpoint(cfg)
    if (effectiveUrl.isBlank()) return null
    val effectivePins = resolveEffectiveVercelPins(cfg, effectiveUrl)
    val devId = computeDeviceShieldId(appContext)
    val draft = vaultStore.loadAdminVercelDraft(devId)
    val builtin = resolveBuiltinGatewayCredentials()
    val useBuiltin = builtin != null && (draft == null || draft.usingBuiltinPassport || draft.hmacSecret.isBlank())
    val hmac = if (useBuiltin) {
      builtin!!.hmacSecret.trim()
    } else {
      draft?.hmacSecret.orEmpty().ifBlank { cfg.vercelHmacKey }.ifBlank { builtin?.hmacSecret.orEmpty() }.trim()
    }
    val reqPass = if (useBuiltin) {
      builtin!!.requestPass.trim()
    } else {
      draft?.requestPass.orEmpty().ifBlank { cfg.vercelRequestPass }.ifBlank { builtin?.requestPass.orEmpty() }.trim()
    }
    if (hmac.length < 16 || reqPass.isBlank()) return null
    return ClientGatewayCreds(effectiveUrl, effectivePins, hmac, reqPass)
  }

  private suspend fun resolveAdminAuthContext(): AdminActionAuthContext? {
    val cfg = loadCachedGlobalConfig()
    val secrets = loadVercelAdminSecrets()
    val url = resolveEffectiveVercelEndpoint(cfg).ifBlank { secrets.endpointUrl.trim() }
    if (url.isBlank()) return null
    val pins = resolveEffectiveVercelPins(cfg, url).ifBlank { secrets.certPinsCsv }
    val builtin = resolveBuiltinGatewayCredentials()
    val useBuiltin = secrets.usingBuiltinPassport && builtin != null
    val adminSecret = if (useBuiltin) {
      builtin!!.adminSecret.trim()
    } else {
      secrets.adminSecret.ifBlank { builtin?.adminSecret.orEmpty() }.trim()
    }
    val sessionToken = cachedOnlineSession?.listToken.orEmpty().trim()
    val hmac = if (useBuiltin) {
      builtin!!.hmacSecret.trim()
    } else {
      secrets.hmacSecret.ifBlank { cfg.vercelHmacKey }.ifBlank { builtin?.hmacSecret.orEmpty() }.trim()
    }
    val reqPass = if (useBuiltin) {
      builtin!!.requestPass.trim()
    } else {
      secrets.requestPass.ifBlank { cfg.vercelRequestPass }.ifBlank { builtin?.requestPass.orEmpty() }.trim()
    }
    if (adminSecret.length < 12 && sessionToken.isBlank()) return null
    return AdminActionAuthContext(
      url = url,
      pins = pins,
      adminSecret = adminSecret,
      sessionToken = sessionToken,
      hmac = hmac,
      reqPass = reqPass,
    )
  }

  fun hasEmbeddedVercelGateway(): Boolean {
    return !RuntimeVault.resolveEmbeddedVercelUrl(appContext).isNullOrBlank() &&
      resolveBuiltinGatewayCredentials() != null
  }

  fun hasConfiguredVercelGateway(): Boolean {
    return resolveClientGatewayCreds() != null
  }

  suspend fun pingVercelGatewayLive(deviceId: String, deviceName: String): Boolean {
    val cfg = loadCachedGlobalConfig()
    val creds = resolveClientGatewayCreds(cfg) ?: return false
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    val res = VercelApiClient.verifyPreRun(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      mode = "FREE",
      vipKeyId = "",
      apkCertSha256 = certSha,
      appVersion = BuildConfig.VERSION_NAME,
    )
    if (res.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, res.capturedPinsCsv)
    }
    applySyncedRemoteNotif(res.notif)
    applySyncedAppBundle(res.appSyncConfig, res.appSyncPost)
    return res.ok
  }

  internal fun resolveEffectiveVercelEndpoint(cfg: GlobalAppConfigRecord): String {
    val (armedUrl, _) = vaultStore.loadArmedVercelEndpoint()
    val embeddedUrl = RuntimeVault.resolveEmbeddedVercelUrl(appContext).orEmpty().trim()
    return armedUrl.trim()
      .ifBlank { cfg.vercelApiUrl.trim() }
      .ifBlank { embeddedUrl }
      .trim()
  }

  internal fun resolveEffectiveVercelPins(cfg: GlobalAppConfigRecord, effectiveUrl: String): String {
    val (armedUrl, armedPins) = vaultStore.loadArmedVercelEndpoint()
    if (armedPins.isNotBlank() && armedUrl.trim() == effectiveUrl.trim()) {
      return armedPins.trim()
    }
    if (cfg.vercelCertPins.isNotBlank() && cfg.vercelApiUrl.trim() == effectiveUrl.trim()) {
      return cfg.vercelCertPins.trim()
    }
    return ""
  }

  fun isWatchdogCooldownActive(isVip: Boolean): Boolean = vaultStore.isWatchdogCooldownActive(isVip)

  fun markWatchdogPassed(isVip: Boolean) = vaultStore.markWatchdogPassed(isVip)

  fun clearWatchdogCooldown() = vaultStore.clearWatchdogCooldown()

  private suspend fun reportCrackToVercelIndependent(
    deviceId: String,
    deviceName: String,
    reason: String,
    apkCertSha256: String,
  ): Boolean {
    val creds = resolveClientGatewayCreds() ?: return false
    return try {
      VercelApiClient.reportCrackAttempt(
        rawUrl = creds.url,
        certPinsCsv = creds.pins,
        hmacSecret = creds.hmac,
        requestPass = creds.reqPass,
        deviceId = deviceId,
        deviceName = deviceName,
        reason = reason,
        apkCertSha256 = apkCertSha256,
        appVersion = BuildConfig.VERSION_NAME,
      )
    } catch (_: Throwable) {
      false
    }
  }

  suspend fun reportTamperBan(
    deviceId: String,
    deviceName: String,
    reason: String,
  ): Boolean {
    val cleanId = deviceId.trim().lowercase()
    if (!HEX64_REGEX.matches(cleanId)) return false
    val cleanReason = reason.trim().ifBlank { "Security tamper detected" }.take(200)
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    vaultStore.saveBlockedStatus(true, cleanReason)
    val reported = reportCrackToVercelIndependent(cleanId, deviceName, cleanReason, certSha)
    if (!reported) {
      prefs.edit().putString(KEY_PENDING_TAMPER_REASON, cleanReason).apply()
    } else {
      prefs.edit().remove(KEY_PENDING_TAMPER_REASON).apply()
    }
    return reported
  }

  suspend fun flushPendingTamperReports(deviceId: String, deviceName: String) {
    val pendingReason = prefs.getString(KEY_PENDING_TAMPER_REASON, "").orEmpty().trim()
    if (pendingReason.isEmpty()) return
    reportTamperBan(deviceId, deviceName, pendingReason)
  }

  private class ThirtyDayLimitViolation(message: String) : Exception(message)

  private suspend fun triggerThirtyDayLimitBan(
    deviceId: String,
    deviceName: String,
    reason: String,
  ): Nothing {
    clearLocalVipGrant()
    reportTamperBan(deviceId, deviceName, reason)
    IntegrityGuard.triggerServerBanLock(appContext, reason)
    throw ThirtyDayLimitViolation(reason)
  }

  suspend fun verifyVipAccessOnlineOnce(
    deviceId: String,
    deviceName: String,
    @Suppress("UNUSED_PARAMETER") forceBlockedCheck: Boolean = true,
  ): Result<VipAccessState> {
    val grant = vaultStore.loadValidVipGrant(deviceId)
    val isAdminNow = cachedOnlineSession != null
    val creds = resolveClientGatewayCreds()
      ?: return Result.failure(IllegalStateException("Vercel Gateway is not configured."))

    if (grant == null) {
      val syncOutcome = syncNormalUserViaVercel(
        isVip = false,
        activeKey = "",
        deviceId = deviceId,
        deviceName = deviceName,
      )
      return if (syncOutcome.blocked && !isAdminNow) {
        clearLocalVipGrant()
        Result.success(
          VipAccessState(
            vipActive = false,
            isAdmin = false,
            adminEmail = currentAdminEmail(),
            deviceShieldId = deviceId,
            deviceName = deviceName,
            isBlocked = true,
            blockReason = syncOutcome.blockReason.ifBlank { "This device is blocked by Admin." },
          ),
        )
      } else {
        Result.success(loadCurrentLocalVipAccess(deviceId, deviceName))
      }
    }

    val vRes = VercelApiClient.verifyVipKey(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      vipKeyId = grant.keyId,
    )
    if (!vRes.ok && vRes.errorCode == "NETWORK_FAIL") {
      return Result.failure(IllegalStateException(vRes.errorMessage.ifBlank { "Network error" }))
    }
    if (vRes.blocked && !isAdminNow) {
      clearLocalVipGrant()
      val rsn = vRes.errorMessage.ifBlank { "This device is blocked by Admin." }
      vaultStore.saveBlockedStatus(true, rsn)
      return Result.success(
        VipAccessState(
          vipActive = false,
          isAdmin = false,
          adminEmail = currentAdminEmail(),
          deviceShieldId = deviceId,
          deviceName = deviceName,
          isBlocked = true,
          blockReason = rsn,
        ),
      )
    }
    if (!vRes.valid && !isAdminNow) {
      clearLocalVipGrant()
      return Result.success(
        VipAccessState(
          vipActive = false,
          isAdmin = false,
          adminEmail = currentAdminEmail(),
          deviceShieldId = deviceId,
          deviceName = deviceName,
        ),
      )
    }
    vaultStore.saveBlockedStatus(false, "")
    val durHours = vRes.durationHours.coerceIn(1L, LocalVipVaultStore.MAX_VIP_HOURS)
    val redeemedMs = vRes.redeemedAtMs.takeIf { it > 0L } ?: grant.redeemedAtMs
    val expMs = vRes.expiresAtMs.takeIf { it > 0L } ?: grant.expiresAtMs
    if (expMs - System.currentTimeMillis() > LocalVipVaultStore.MAX_VIP_HOURS * 3600_000L + 120_000L && !isAdminNow) {
      triggerThirtyDayLimitBan(deviceId, deviceName, "Tampered VIP key exceeded 30-day limit.")
    }
    val wallNow = System.currentTimeMillis()
    val elapsedNow = SystemClock.elapsedRealtime()
    val anchorSrvMs = if (grant.anchorServerMs > 0L) grant.anchorServerMs else wallNow
    val anchorElMs = if (grant.anchorServerMs > 0L && grant.anchorElapsedMs > 0L) grant.anchorElapsedMs else elapsedNow
    val offsetMs = if (grant.anchorServerMs > 0L) grant.serverClockOffsetMs else 0L
    vaultStore.saveVipGrant(
      deviceId = deviceId,
      keyId = grant.keyId,
      redeemedAtMs = redeemedMs,
      expiresAtMs = expMs,
      durationHours = durHours,
      serverClockOffsetMs = offsetMs,
      anchorServerMs = anchorSrvMs,
      anchorElapsedMs = anchorElMs,
    )
    return Result.success(loadCurrentLocalVipAccess(deviceId, deviceName))
  }

  fun clearLocalVipGrant() {
    vaultStore.clearVipGrant()
    clearWatchdogCooldown()
    invalidateRamVaultSecretCache()
  }

  suspend fun activateVipKey(
    rawKey: String,
    deviceId: String,
    deviceName: String,
    @Suppress("UNUSED_PARAMETER") pauseNewRedemptions: Boolean = false,
  ): Result<VipAccessState> {
    val cleanKey = rawKey.trim()
    if (!KEY_REGEX.matches(cleanKey)) {
      return Result.failure(VipActivationFailure.InvalidFormat("Invalid VIP Key format. Please check and try again."))
    }
    val isAdmin = cachedOnlineSession != null
    val creds = resolveClientGatewayCreds()
      ?: return Result.failure(IllegalStateException("Vercel Gateway is not configured."))
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    val authCtx = resolveAdminAuthContext()
    val redeemRes = VercelApiClient.redeemVipKey(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      vipKeyId = cleanKey,
      apkCertSha256 = certSha,
      adminSecret = authCtx?.adminSecret.orEmpty(),
      sessionToken = authCtx?.sessionToken.orEmpty(),
      isAdmin = isAdmin,
    )
    if (redeemRes.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, redeemRes.capturedPinsCsv)
    }
    if (redeemRes.deviceBlocked && !isAdmin) {
      val reason = redeemRes.errorMessage.ifBlank { "This device is blocked by Admin." }
      vaultStore.saveBlockedStatus(true, reason)
      return Result.failure(VipActivationFailure.KeyDisabled(reason))
    }
    if (!redeemRes.ok) {
      val msg = redeemRes.errorMessage.ifBlank { "Failed to activate VIP key." }
      val err: Exception = when (redeemRes.errorCode) {
        "KEY_NOT_FOUND" -> VipActivationFailure.KeyNotFound(msg)
        "KEY_DISABLED", "REDEMPTIONS_PAUSED", "DEVICE_BLOCKED", "DEVICE_LIMIT" ->
          VipActivationFailure.KeyDisabled(msg)
        "KEY_LIMIT_REACHED", "SLOTS_EXHAUSTED" -> VipActivationFailure.KeyLimitReached(msg)
        "KEY_EXPIRED" -> VipActivationFailure.KeyExpired(msg)
        "VIP_LIMIT_EXCEEDED" -> {
          IntegrityGuard.triggerServerBanLock(appContext, msg)
          VipActivationFailure.KeyDisabled(msg)
        }
        else -> IllegalStateException(msg)
      }
      return Result.failure(err)
    }

    val durationHours = redeemRes.durationHours.coerceIn(1L, LocalVipVaultStore.MAX_VIP_HOURS)
    val wallNow = System.currentTimeMillis()
    val elapsedNow = SystemClock.elapsedRealtime()
    val serverExpMs = redeemRes.expiresAtMs.takeIf { it > 0L }
      ?: (wallNow + durationHours * 3600_000L)
    if (serverExpMs - wallNow > LocalVipVaultStore.MAX_VIP_HOURS * 3600_000L + 120_000L && !isAdmin) {
      triggerThirtyDayLimitBan(deviceId, deviceName, "Tampered VIP grant exceeded 30-day limit.")
    }
    val serverRedeemMs = redeemRes.redeemedAtMs.takeIf { it > 0L } ?: wallNow
    vaultStore.saveBlockedStatus(false, "")
    vaultStore.saveVipGrant(
      deviceId = deviceId,
      keyId = redeemRes.keyId.ifBlank { cleanKey },
      redeemedAtMs = serverRedeemMs,
      expiresAtMs = serverExpMs,
      durationHours = durationHours,
      serverClockOffsetMs = 0L,
      anchorServerMs = wallNow,
      anchorElapsedMs = elapsedNow,
    )
    return Result.success(loadCurrentLocalVipAccess(deviceId, deviceName, isAdminKnown = isAdmin))
  }

  fun loadCachedAdminUsers(): List<AppUserRecord> = vaultStore.loadCachedUserDirectory()

  fun getAdminUsersCachedAtMs(): Long = vaultStore.getUserDirectoryCachedAtMs()

  suspend fun registerUserCheckInIfNeeded(
    deviceId: String,
    deviceName: String,
    appVersion: String,
    vipActive: Boolean,
    vipKeyId: String = "",
    forceVercel: Boolean = false,
  ) {
    if (!forceVercel && !vaultStore.shouldCheckInUser(vipActive, appVersion)) return
    val syncOutcome = syncNormalUserViaVercel(
      isVip = vipActive,
      activeKey = vipKeyId,
      deviceId = deviceId,
      deviceName = deviceName,
    )
    if (syncOutcome.ok && !syncOutcome.blocked) {
      vaultStore.markUserCheckedIn(vipActive, appVersion)
    }
  }

  suspend fun syncNormalUserViaVercel(
    isVip: Boolean,
    activeKey: String,
    deviceId: String,
    deviceName: String,
  ): VercelNormalSyncOutcome {
    val creds = resolveClientGatewayCreds()
      ?: return VercelNormalSyncOutcome(ok = false, errorMessage = "Vercel Gateway not configured.")
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    val res = VercelApiClient.reportMemberCheckIn(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      appVersion = BuildConfig.VERSION_NAME,
      vipActive = isVip,
      vipKeyId = if (isVip) activeKey else "",
      apkCertSha256 = certSha,
    )
    if (res.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, res.capturedPinsCsv)
    }
    applySyncedRemoteNotif(res.notif)
    applySyncedAppBundle(res.appSyncConfig, res.appSyncPost)
    val isAdminNow = cachedOnlineSession != null
    if (res.blocked && !isAdminNow) {
      val rsn = res.message.ifBlank { "This device is blocked by Admin." }
      vaultStore.saveBlockedStatus(true, rsn)
      return VercelNormalSyncOutcome(
        ok = true,
        blocked = true,
        blockReason = rsn,
        vipValid = false,
        config = loadCachedGlobalConfig(),
        post = loadCachedVipFreePost(),
        notif = res.notif,
      )
    }
    if (!res.ok) {
      return VercelNormalSyncOutcome(
        ok = false,
        errorMessage = res.message.ifBlank { "Failed to reach Vercel server." },
      )
    }
    vaultStore.saveBlockedStatus(false, "")
    vaultStore.markUserCheckedIn(isVip && res.vipValid, BuildConfig.VERSION_NAME)
    if (isVip && !res.vipValid && !isAdminNow) {
      clearLocalVipGrant()
    }
    return VercelNormalSyncOutcome(
      ok = true,
      blocked = false,
      vipValid = if (isVip) res.vipValid else true,
      vipCode = res.vipCode,
      vipError = res.vipError,
      config = res.appSyncConfig ?: loadCachedGlobalConfig(),
      post = res.appSyncPost ?: loadCachedVipFreePost(),
      notif = res.notif,
    )
  }

  private suspend fun fetchTelemetryOrFail(force: Boolean, includeVaultPlain: Boolean = true): VercelPanelTelemetry {
    val ctx = resolveAdminAuthContext()
      ?: throw AdminSessionExpiredException("Admin session missing. Please sign in again.")
    val knownUsers = vaultStore.loadCachedUserDirectory()
    val telemetry = VercelApiClient.fetchPanelStatus(
      rawUrl = ctx.url,
      certPinsCsv = ctx.pins,
      adminSecret = ctx.adminSecret,
      sessionToken = ctx.sessionToken,
      includeVaultPlain = includeVaultPlain,
      force = force,
      knownUsers = knownUsers,
    )
    if (!telemetry.ok) {
      val explicitAuthFail = telemetry.httpCode in listOf(401, 403) ||
        telemetry.errorCode in setOf("INVALID_SESSION", "SESSION_EXPIRED", "UNAUTHORIZED", "BAD_SIG")
      if (explicitAuthFail && ctx.sessionToken.isNotBlank()) {
        // Double check session endpoint explicitly before revoking local state
        val check = if (ctx.hmac.length >= 16) {
          VercelApiClient.verifyAdminSession(ctx.url, ctx.pins, ctx.hmac, ctx.sessionToken)
        } else {
          null
        }
        if (check == null || check.httpCode in listOf(401, 403) || !check.valid && check.errorCode != "NETWORK_FAIL") {
          persistOnlineSession(null)
          throw AdminSessionExpiredException(
            telemetry.errorMessage.ifBlank { "Admin session expired or password changed. Please sign in again." },
          )
        }
      }
      throw IllegalStateException(telemetry.errorMessage.ifBlank { "Failed to sync from Vercel." })
    }
    telemetry.vaultStatus?.let { latestVaultSecretsStatus = it }
    telemetry.fullConfig?.let { remoteCfg ->
      val local = vaultStore.loadCachedGlobalConfig()
      vaultStore.saveGlobalConfig(
        remoteCfg.copy(
          vercelApiUrl = ctx.url,
          vercelCertPins = ctx.pins.ifBlank { local.vercelCertPins },
          vercelHmacKey = ctx.hmac.ifBlank { local.vercelHmacKey },
          vercelRequestPass = ctx.reqPass.ifBlank { local.vercelRequestPass },
        ),
      )
    }
    telemetry.freePost?.let { vaultStore.saveVipFreePost(it) }
    return telemetry
  }

  suspend fun fetchAdminUsersDirectoryOnce(force: Boolean = false): Pair<List<AppUserRecord>, Long> =
    withContext(Dispatchers.IO) {
      val cached = vaultStore.loadCachedUserDirectory()
      val cachedAt = vaultStore.getUserDirectoryCachedAtMs()
      if (!force && cached.isNotEmpty() && vaultStore.isUserDirectoryCacheFresh()) {
        return@withContext cached to cachedAt
      }
      val telemetry = fetchTelemetryOrFail(force = true, includeVaultPlain = false)
      val merged = mergeAppUsersCumulative(cached, telemetry.users)
      val savedAt = vaultStore.saveUserDirectory(merged)
      merged to savedAt
    }

  suspend fun fetchAdminDashboardData(forceUsers: Boolean = false): Result<AdminDashboardSnapshot> =
    withContext(Dispatchers.IO) {
      try {
        val telemetry = fetchTelemetryOrFail(
          force = forceUsers || !vaultStore.isUserDirectoryCacheFresh(),
          includeVaultPlain = true,
        )
        val dismissedSet = loadLocalAlertIdSet(KEY_LOCAL_DISMISSED_ALERTS)
        val readSet = loadLocalAlertIdSet(KEY_LOCAL_READ_ALERTS)
        val filteredAlerts = telemetry.tamperAlerts
          .filter { it.alertId !in dismissedSet && it.id !in dismissedSet }
          .map { a -> if (a.alertId in readSet || a.id in readSet) a.copy(read = true) else a }

        val existingUsers = vaultStore.loadCachedUserDirectory()
        val mergedUsers = mergeAppUsersCumulative(existingUsers, telemetry.users)
        val usersCachedAt = if (mergedUsers.isNotEmpty()) {
          vaultStore.saveUserDirectory(mergedUsers)
        } else {
          vaultStore.getUserDirectoryCachedAtMs()
        }
        Result.success(
          AdminDashboardSnapshot(
            keys = telemetry.vipKeys,
            blockedDevices = telemetry.blockedDevices,
            lockouts = telemetry.lockouts,
            tamperAlerts = filteredAlerts,
            users = mergedUsers,
            usersCachedAtMs = usersCachedAt,
          ),
        )
      } catch (e: Exception) {
        Result.failure(e)
      }
    }

  suspend fun fetchAdminTamperAlertsOnce(@Suppress("UNUSED_PARAMETER") isGoogleAdmin: Boolean = false): List<TamperAlertRecord> {
    return try {
      val telemetry = fetchTelemetryOrFail(force = false, includeVaultPlain = false)
      val dismissedSet = loadLocalAlertIdSet(KEY_LOCAL_DISMISSED_ALERTS)
      val readSet = loadLocalAlertIdSet(KEY_LOCAL_READ_ALERTS)
      telemetry.tamperAlerts
        .filter { it.alertId !in dismissedSet && it.id !in dismissedSet }
        .map { a -> if (a.alertId in readSet || a.id in readSet) a.copy(read = true) else a }
    } catch (_: Exception) {
      emptyList()
    }
  }

  private suspend fun executePanelAction(
    action: String,
    data: JSONObject = JSONObject(),
  ): Result<com.example.network.VercelPanelActionResult> {
    val ctx = resolveAdminAuthContext()
      ?: return Result.failure(AdminSessionExpiredException("Admin session required. Please sign in again."))
    val res = VercelApiClient.sendPanelAction(
      rawUrl = ctx.url,
      certPinsCsv = ctx.pins,
      adminSecret = ctx.adminSecret,
      sessionToken = ctx.sessionToken,
      action = action,
      data = data,
    )
    if (res.ok) return Result.success(res)
    if (res.httpCode in listOf(401, 403) && res.errorCode in setOf("INVALID_SESSION", "SESSION_EXPIRED")) {
      return Result.failure(AdminSessionExpiredException(res.errorMessage.ifBlank { "Admin session expired." }))
    }
    return Result.failure(IllegalStateException(res.errorMessage.ifBlank { "Action '$action' failed." }))
  }

  suspend fun markTamperAlertRead(alertId: String): Result<Unit> {
    if (!ALERT_ID_REGEX.matches(alertId)) return Result.failure(IllegalArgumentException("Invalid alert ID"))
    addLocalAlertId(KEY_LOCAL_READ_ALERTS, alertId)
    return executePanelAction("mark-tamper-read", JSONObject().apply { put("alertId", alertId) }).map { }
  }

  suspend fun deleteTamperAlert(alertId: String): Result<Unit> {
    if (!ALERT_ID_REGEX.matches(alertId)) return Result.failure(IllegalArgumentException("Invalid alert ID"))
    addLocalAlertId(KEY_LOCAL_DISMISSED_ALERTS, alertId)
    return executePanelAction("delete-tamper-alert", JSONObject().apply { put("alertId", alertId) }).map { }
  }

  suspend fun publishVipFreePost(
    enabled: Boolean,
    title: String,
    content: String,
    linkUrl: String,
  ): Result<Unit> {
    val cleanLink = sanitizeHttpUrl(linkUrl)
    val safeTitle = title.trim().ifBlank { "vip key free" }.take(100)
    val safeContent = content.trim().take(1000)
    val data = JSONObject().apply {
      put("enabled", enabled)
      put("title", safeTitle)
      put("content", safeContent)
      put("linkUrl", cleanLink)
    }
    return executePanelAction("publish-post", data).map {
      vaultStore.saveVipFreePost(
        VipFreePostRecord(
          id = "vip_free",
          enabled = enabled,
          title = safeTitle,
          content = safeContent,
          linkUrl = cleanLink,
          updatedAt = AppTimestamp(Date()),
        ),
      )
    }
  }

  suspend fun createAdminVipKey(
    customKey: String,
    keyPrefix: String,
    durationHours: Int,
    maxUsers: Int,
    note: String,
  ): Result<String> {
    val clampedHours = durationHours.coerceIn(1, LocalVipVaultStore.MAX_VIP_HOURS.toInt())
    val clampedDays = ((clampedHours + 23) / 24).coerceAtLeast(1)
    val clampedUsers = maxUsers.coerceIn(1, 10_000)
    val cleanCustom = customKey.trim().replace(' ', '-')
    val keyId = if (cleanCustom.isNotEmpty()) cleanCustom else generateRandomVipKey(keyPrefix)
    if (!KEY_REGEX.matches(keyId)) {
      return Result.failure(IllegalArgumentException("Key must be 4-64 chars (letters, digits, '-' or '_')."))
    }
    val data = JSONObject().apply {
      put("keyId", keyId)
      put("keyPrefix", keyPrefix.trim().uppercase().take(12).ifBlank { "ARIYAN" })
      put("durationHours", clampedHours)
      put("durationDays", clampedDays)
      put("maxUsers", clampedUsers)
      put("note", note.trim().take(160))
    }
    return executePanelAction("create-vip-key", data).map { res ->
      res.rawJson?.optString("keyId").orEmpty().ifBlank { keyId }
    }
  }

  suspend fun bulkCreateAdminVipKeys(
    count: Int,
    keyPrefix: String,
    durationHours: Int,
    maxUsers: Int,
    note: String,
  ): Result<List<String>> {
    val safeCount = count.coerceIn(1, 50)
    val clampedHours = durationHours.coerceIn(1, LocalVipVaultStore.MAX_VIP_HOURS.toInt())
    val clampedDays = ((clampedHours + 23) / 24).coerceAtLeast(1)
    val clampedUsers = maxUsers.coerceIn(1, 10_000)
    val data = JSONObject().apply {
      put("count", safeCount)
      put("keyPrefix", keyPrefix.trim().uppercase().take(12).ifBlank { "ARIYAN" })
      put("durationHours", clampedHours)
      put("durationDays", clampedDays)
      put("maxUsers", clampedUsers)
      put("note", note.trim().take(160))
    }
    return executePanelAction("bulk-create-vip-keys", data).map { res ->
      val arr = res.rawJson?.optJSONArray("createdKeys") ?: JSONArray()
      buildList(arr.length()) {
        for (i in 0 until arr.length()) {
          val k = arr.optString(i).trim()
          if (k.isNotEmpty()) add(k)
        }
      }
    }
  }

  suspend fun setAdminKeyActive(keyId: String, active: Boolean): Result<Unit> {
    if (!KEY_REGEX.matches(keyId)) return Result.failure(IllegalArgumentException("Invalid key ID"))
    val data = JSONObject().apply {
      put("keyId", keyId)
      put("active", active)
    }
    return executePanelAction("toggle-vip-key", data).map { }
  }

  suspend fun extendAdminVipKeyHours(keyId: String, extraHours: Int): Result<Long> {
    if (!KEY_REGEX.matches(keyId)) return Result.failure(IllegalArgumentException("Invalid key ID"))
    val safeExtra = extraHours.coerceIn(1, LocalVipVaultStore.MAX_VIP_HOURS.toInt())
    val data = JSONObject().apply {
      put("keyId", keyId)
      put("extraHours", safeExtra)
    }
    return executePanelAction("extend-vip-key", data).map { res ->
      res.rawJson?.optLong("durationHours", safeExtra.toLong()) ?: safeExtra.toLong()
    }
  }

  suspend fun increaseAdminKeySlots(keyId: String, extraSlots: Int): Result<Int> {
    if (!KEY_REGEX.matches(keyId)) return Result.failure(IllegalArgumentException("Invalid key ID"))
    val safeExtra = extraSlots.coerceIn(1, 1000)
    val data = JSONObject().apply {
      put("keyId", keyId)
      put("extraSlots", safeExtra)
    }
    return executePanelAction("add-vip-slots", data).map { res ->
      res.rawJson?.optInt("maxUsers", safeExtra + 1) ?: (safeExtra + 1)
    }
  }

  suspend fun deleteAdminKey(keyId: String): Result<Unit> {
    if (!KEY_REGEX.matches(keyId)) return Result.failure(IllegalArgumentException("Invalid key ID"))
    return executePanelAction("delete-vip-key", JSONObject().apply { put("keyId", keyId) }).map { }
  }

  suspend fun adminRevokeVipKey(keyId: String): Result<Unit> =
    setAdminKeyActive(keyId, active = false)

  suspend fun adminBlockDevice(
    targetDeviceId: String,
    targetDeviceName: String,
    reason: String = "Blocked by Admin",
  ): Result<Unit> {
    if (!HEX64_REGEX.matches(targetDeviceId)) {
      return Result.failure(IllegalArgumentException("Invalid device shield ID"))
    }
    val data = JSONObject().apply {
      put("deviceId", targetDeviceId)
      put("deviceName", targetDeviceName.trim().ifBlank { "Device" }.take(120))
      put("blocked", true)
      put("reason", reason.trim().ifBlank { "Blocked by Admin" }.take(180))
    }
    return executePanelAction("block-device", data).map { }
  }

  suspend fun adminUnblockDevice(targetDeviceId: String): Result<Unit> {
    if (!HEX64_REGEX.matches(targetDeviceId)) {
      return Result.failure(IllegalArgumentException("Invalid device shield ID"))
    }
    val data = JSONObject().apply {
      put("deviceId", targetDeviceId)
      put("blocked", false)
      put("reason", "")
    }
    return executePanelAction("block-device", data).map {
      if (targetDeviceId == computeDeviceShieldId(appContext)) {
        vaultStore.saveBlockedStatus(false, "")
      }
    }
  }

  private fun buildConfigJsonObject(config: GlobalAppConfigRecord): JSONObject = JSONObject().apply {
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
    put("groupJoinUrl", sanitizeHttpUrl(config.groupJoinUrl))
    put("forceUpdateUrl", sanitizeHttpUrl(config.forceUpdateUrl))
    put("supportUrl", sanitizeHttpUrl(config.supportUrl))
    put("channelUrl", sanitizeHttpUrl(config.channelUrl))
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
    put("pinnedCertHashes", normalizePinnedCertHashesCsv(config.pinnedCertHashes))
    put("freeVaultVersion", config.freeVaultVersion)
    put("vipVaultVersion", config.vipVaultVersion)
    put("minAppVersionCode", config.minAppVersionCode.coerceAtLeast(BuildConfig.VERSION_CODE))
  }

  suspend fun updateGlobalAppConfig(config: GlobalAppConfigRecord): Result<Unit> {
    val cleanPins = normalizePinnedCertHashesCsv(config.pinnedCertHashes)
    val sanitized = config.copy(
      maintenanceMessage = config.maintenanceMessage.trim().take(200),
      forceUpdateTitle = config.forceUpdateTitle.trim().take(80),
      announcement = config.announcement.trim().take(300),
      bannerAccent = config.bannerAccent.trim().uppercase().ifBlank { "GOLD" },
      notifTitle = config.notifTitle.trim().take(100),
      notifMessage = config.notifMessage.trim().take(400),
      notifAccent = config.notifAccent.trim().uppercase().ifBlank { "CYAN" },
      groupJoinTitle = config.groupJoinTitle.trim().ifBlank { "Join Official Group" }.take(60),
      groupJoinMessage = config.groupJoinMessage.trim().take(240),
      groupJoinUrl = sanitizeHttpUrl(config.groupJoinUrl),
      forceUpdateUrl = sanitizeHttpUrl(config.forceUpdateUrl),
      supportUrl = sanitizeHttpUrl(config.supportUrl),
      channelUrl = sanitizeHttpUrl(config.channelUrl),
      appTitleOverride = config.appTitleOverride.trim().take(40),
      appSubtitleOverride = config.appSubtitleOverride.trim().take(60),
      terminalFontSizeSp = config.terminalFontSizeSp.coerceIn(8, 16),
      maxTerminalLines = config.maxTerminalLines.coerceIn(60, 2000),
      macro1Label = config.macro1Label.trim().ifBlank { "Input 1" }.take(24),
      macro1Command = config.macro1Command.trim().ifBlank { "1" }.take(64),
      macro2Label = config.macro2Label.trim().ifBlank { "Input 2" }.take(24),
      macro2Command = config.macro2Command.trim().ifBlank { "2" }.take(64),
      pinnedCertHashes = cleanPins,
      minAppVersionCode = config.minAppVersionCode.coerceAtLeast(BuildConfig.VERSION_CODE),
    )
    return executePanelAction("update-config", buildConfigJsonObject(sanitized)).map {
      vaultStore.saveGlobalConfig(sanitized)
    }
  }

  suspend fun resetGlobalAppConfigToDefaults(): Result<Unit> {
    val current = loadCachedGlobalConfig()
    val reset = GlobalAppConfigRecord(
      id = "global",
      vercelApiUrl = current.vercelApiUrl,
      vercelCertPins = current.vercelCertPins,
      vercelHmacKey = current.vercelHmacKey,
      vercelRequestPass = current.vercelRequestPass,
      freeVaultVersion = current.freeVaultVersion,
      vipVaultVersion = current.vipVaultVersion,
      pinnedCertHashes = current.pinnedCertHashes,
    )
    return updateGlobalAppConfig(reset)
  }

  suspend fun updatePinnedCertHashes(
    csv: String,
    currentConfig: GlobalAppConfigRecord,
  ): Result<GlobalAppConfigRecord> {
    val normalized = normalizePinnedCertHashesCsv(csv)
    val next = currentConfig.copy(pinnedCertHashes = normalized)
    return updateGlobalAppConfig(next).map { next }
  }

  fun saveNetworkRouteSettings(settings: NetworkRouteSettings) {
    vaultStore.saveNetworkRouteSettings(computeDeviceShieldId(appContext), settings)
  }

  fun loadNetworkRouteSettings(): NetworkRouteSettings {
    return vaultStore.loadNetworkRouteSettings(computeDeviceShieldId(appContext))
  }

  suspend fun loadAdminRuntimeVaultSecrets(): Result<AdminVaultSecretsStatus> {
    return try {
      val telemetry = fetchTelemetryOrFail(force = false, includeVaultPlain = true)
      Result.success(telemetry.vaultStatus ?: AdminVaultSecretsStatus())
    } catch (e: Exception) {
      latestVaultSecretsStatus?.let { return Result.success(it) }
      Result.failure(e)
    }
  }

  fun saveAdminVercelDraft(draft: VercelAdminSecrets) {
    val devId = computeDeviceShieldId(appContext)
    vaultStore.saveAdminVercelDraft(devId, draft)
    if (draft.endpointUrl.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(draft.endpointUrl, draft.certPinsCsv)
    }
  }

  fun clearAdminVercelDraft() {
    vaultStore.clearAdminVercelDraft()
  }

  fun resolveBuiltinGatewayCredentials(): VercelAdminSecrets? {
    val admEmail = resolvedAdminEmail()
    val builtin = RuntimeVault.resolveBuiltinGatewaySecrets(appContext, admEmail) ?: return null
    val embeddedUrl = RuntimeVault.resolveEmbeddedVercelUrl(appContext).orEmpty()
    val (armedUrl, armedPins) = vaultStore.loadArmedVercelEndpoint()
    val cfg = loadCachedGlobalConfig()
    val url = armedUrl.ifBlank { cfg.vercelApiUrl }.ifBlank { embeddedUrl }
    val pins = armedPins.ifBlank { cfg.vercelCertPins }
    return VercelAdminSecrets(
      endpointUrl = url,
      certPinsCsv = pins,
      hmacSecret = builtin.hmacSecret,
      requestPass = builtin.requestPass,
      adminSecret = builtin.adminSecret,
      masterKey = builtin.masterKey,
      usingBuiltinPassport = true,
    )
  }

  fun resetVercelToBuiltinPassport(currentUrl: String = ""): VercelAdminSecrets? {
    val builtin = resolveBuiltinGatewayCredentials() ?: return null
    val cfg = loadCachedGlobalConfig()
    val targetUrl = currentUrl.trim()
      .ifBlank { builtin.endpointUrl }
      .ifBlank { cfg.vercelApiUrl }
    val next = builtin.copy(
      endpointUrl = targetUrl,
      certPinsCsv = if (targetUrl == cfg.vercelApiUrl) cfg.vercelCertPins else "",
      usingBuiltinPassport = true,
    )
    saveAdminVercelDraft(next)
    return next
  }

  suspend fun loadVercelAdminSecrets(): VercelAdminSecrets {
    val devId = computeDeviceShieldId(appContext)
    val cfg = loadCachedGlobalConfig()
    val draft = vaultStore.loadAdminVercelDraft(devId)
    val (armedUrl, armedPins) = vaultStore.loadArmedVercelEndpoint()
    val builtin = resolveBuiltinGatewayCredentials()

    val effectiveUrl = armedUrl
      .ifBlank { draft?.endpointUrl.orEmpty() }
      .ifBlank { cfg.vercelApiUrl }
      .ifBlank { builtin?.endpointUrl.orEmpty() }
    val effectivePins = armedPins
      .ifBlank { draft?.certPinsCsv.orEmpty() }
      .ifBlank { cfg.vercelCertPins }

    if (builtin != null && (draft == null || draft.usingBuiltinPassport || draft.hmacSecret.isBlank())) {
      return builtin.copy(
        endpointUrl = effectiveUrl,
        certPinsCsv = effectivePins,
        usingBuiltinPassport = true,
      )
    }
    return VercelAdminSecrets(
      endpointUrl = effectiveUrl,
      certPinsCsv = effectivePins,
      hmacSecret = draft?.hmacSecret?.ifBlank { cfg.vercelHmacKey }.orEmpty().ifBlank { builtin?.hmacSecret.orEmpty() },
      requestPass = draft?.requestPass?.ifBlank { cfg.vercelRequestPass }.orEmpty().ifBlank { builtin?.requestPass.orEmpty() },
      adminSecret = draft?.adminSecret.orEmpty().ifBlank { builtin?.adminSecret.orEmpty() },
      masterKey = draft?.masterKey.orEmpty().ifBlank { builtin?.masterKey.orEmpty() },
      usingBuiltinPassport = false,
    )
  }

  suspend fun saveVerifiedVercelConfig(
    normalizedUrl: String,
    certPinsCsv: String,
    hmacSecret: String,
    requestPass: String,
    adminSecret: String,
    currentConfig: GlobalAppConfigRecord,
  ): Result<GlobalAppConfigRecord> {
    val cleanUrl = VercelApiClient.normalizeVercelEndpoint(normalizedUrl)
    val cleanPins = certPinsCsv.trim()
    val cleanHmac = hmacSecret.trim()
    val cleanReqPass = requestPass.trim()
    if (cleanUrl.isBlank() || cleanPins.isBlank() || cleanHmac.length < 16 || cleanReqPass.isBlank()) {
      return Result.failure(IllegalArgumentException("Incomplete verified Vercel gateway configuration."))
    }
    val nextCfg = currentConfig.copy(
      vercelApiUrl = cleanUrl,
      vercelCertPins = cleanPins,
      vercelHmacKey = cleanHmac,
      vercelRequestPass = cleanReqPass,
    )
    vaultStore.saveArmedVercelEndpoint(cleanUrl, cleanPins)
    vaultStore.saveGlobalConfig(nextCfg)

    if (adminSecret.trim().length >= 12) {
      VercelApiClient.pushFullAdminConfig(
        rawUrl = cleanUrl,
        certPinsCsv = cleanPins,
        hmacSecret = cleanHmac,
        adminSecret = adminSecret.trim(),
        config = nextCfg,
        post = loadCachedVipFreePost(),
      )
    }
    updateGlobalAppConfig(nextCfg)
    return Result.success(nextCfg)
  }

  suspend fun saveAdminRuntimeVaultPasswords(
    freePassword: String,
    vipPassword: String,
    currentConfig: GlobalAppConfigRecord,
    vercelAdminSecret: String = "",
  ): Result<AdminVaultSecretsStatus> {
    val cleanFree = freePassword.trim()
    val cleanVip = vipPassword.trim()
    if (cleanFree.isEmpty() || cleanVip.isEmpty()) {
      return Result.failure(IllegalArgumentException("Both Free and VIP Archive passwords are required."))
    }
    val data = JSONObject().apply {
      put("freePass", cleanFree)
      put("vipPass", cleanVip)
    }
    val actRes = executePanelAction("seal-passwords", data)
    return actRes.fold(
      onSuccess = { res ->
        val nextFreeVer = res.rawJson?.optLong("freeVaultVersion", currentConfig.freeVaultVersion + 1L)
          ?: (currentConfig.freeVaultVersion + 1L)
        val nextVipVer = res.rawJson?.optLong("vipVaultVersion", currentConfig.vipVaultVersion + 1L)
          ?: (currentConfig.vipVaultVersion + 1L)
        vaultStore.saveGlobalConfig(
          currentConfig.copy(
            freeVaultVersion = nextFreeVer,
            vipVaultVersion = nextVipVer,
          ),
        )
        invalidateRamVaultSecretCache()
        val status = AdminVaultSecretsStatus(
          hasFreePassword = true,
          hasVipPassword = true,
          freePassword = cleanFree,
          vipPassword = cleanVip,
          freeVaultVersion = nextFreeVer,
          vipVaultVersion = nextVipVer,
          sealedByVercel = true,
        )
        latestVaultSecretsStatus = status
        Result.success(status)
      },
      onFailure = { err ->
        val ctx = resolveAdminAuthContext()
        val sec = vercelAdminSecret.trim().ifBlank { ctx?.adminSecret.orEmpty() }
        if (ctx != null && sec.length >= 12 && ctx.hmac.length >= 16) {
          val nextVer = currentConfig.vipVaultVersion + 1L
          val sealRes = VercelApiClient.sealVaultViaVercel(
            rawUrl = ctx.url,
            certPinsCsv = ctx.pins,
            hmacSecret = ctx.hmac,
            adminSecret = sec,
            freePass = cleanFree,
            vipPass = cleanVip,
            vaultVersion = nextVer,
          )
          if (sealRes.ok) {
            vaultStore.saveGlobalConfig(
              currentConfig.copy(
                freeVaultVersion = currentConfig.freeVaultVersion + 1L,
                vipVaultVersion = nextVer,
              ),
            )
            invalidateRamVaultSecretCache()
            val status = AdminVaultSecretsStatus(
              hasFreePassword = true,
              hasVipPassword = true,
              freePassword = cleanFree,
              vipPassword = cleanVip,
              freeVaultVersion = currentConfig.freeVaultVersion + 1L,
              vipVaultVersion = nextVer,
              sealedByVercel = true,
            )
            latestVaultSecretsStatus = status
            return Result.success(status)
          }
        }
        Result.failure(err)
      },
    )
  }

  suspend fun resolveRuntimeArchiveSecret(
    isVip: Boolean,
    activeKeyId: String,
    deviceId: String,
    @Suppress("UNUSED_PARAMETER") deviceName: String = "Android Device",
    isAdmin: Boolean,
    forceRefresh: Boolean = false,
  ): RuntimeSecretResolution {
    if (!IntegrityGuard.verifyOrExit(appContext)) {
      return RuntimeSecretResolution.SecurityBlocked("App integrity verification failed.")
    }
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    if (isVip && !isAdmin && !KEY_REGEX.matches(activeKeyId)) {
      clearLocalVipGrant()
      return RuntimeSecretResolution.SecurityBlocked("Invalid VIP key state.")
    }

    val cfg = loadCachedGlobalConfig()
    val requiredVer = if (isVip) cfg.vipVaultVersion else cfg.freeVaultVersion
    val nowElapsed = SystemClock.elapsedRealtime()
    val cachedRam = ramVaultSecretCache
    if (
      !forceRefresh &&
      cachedRam != null &&
      cachedRam.isVip == isVip &&
      cachedRam.deviceId == deviceId &&
      (!isVip || cachedRam.keyId == activeKeyId) &&
      cachedRam.vaultVersion == requiredVer &&
      nowElapsed - cachedRam.fetchedAtElapsedMs in 0L..RAM_SECRET_TTL_MS &&
      cachedRam.secret.isNotBlank()
    ) {
      return RuntimeSecretResolution.Success(cachedRam.secret)
    }

    val creds = resolveClientGatewayCreds(cfg)
      ?: return RuntimeSecretResolution.Missing("Vercel Gateway is not configured.")

    val unlockRes = VercelApiClient.requestRuntimeUnlock(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      mode = if (isVip) "VIP" else "FREE",
      vipKeyId = if (isVip) activeKeyId else "",
      apkCertSha256 = certSha,
      integrityToken = "",
      sealedVaultBlob = "",
    )
    if (unlockRes.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, unlockRes.capturedPinsCsv)
    }

    if (unlockRes.deviceBlocked && !isAdmin) {
      val reason = unlockRes.message.ifBlank { "This device is blocked by Admin." }
      vaultStore.saveBlockedStatus(true, reason)
      clearLocalVipGrant()
      if (unlockRes.errorCode == "CERT_REJECTED" ||
        reason.contains("tamper", ignoreCase = true) ||
        reason.contains("crack", ignoreCase = true)
      ) {
        IntegrityGuard.triggerServerBanLock(appContext, reason)
      }
      return RuntimeSecretResolution.SecurityBlocked(reason)
    }
    if (!unlockRes.ok && unlockRes.errorCode in listOf("VIP_REVOKED", "VIP_EXPIRED", "VIP_NOT_BOUND", "VIP_REQUIRED")) {
      if (!isAdmin) clearLocalVipGrant()
      return RuntimeSecretResolution.SecurityBlocked(unlockRes.message.ifBlank { "VIP license expired or revoked." })
    }
    if (!unlockRes.ok || unlockRes.secret.isBlank()) {
      return RuntimeSecretResolution.Missing(
        unlockRes.message.ifBlank { "Unable to unlock script vault via Vercel." },
      )
    }

    vaultStore.saveBlockedStatus(false, "")
    ramVaultSecretCache = RamVaultSecretEntry(
      isVip = isVip,
      deviceId = deviceId,
      keyId = if (isVip) activeKeyId else "",
      vaultVersion = requiredVer,
      secret = unlockRes.secret,
      fetchedAtElapsedMs = nowElapsed,
    )
    return RuntimeSecretResolution.Success(unlockRes.secret)
  }

  suspend fun verifyPostStartWatchdog(
    isVip: Boolean,
    activeKey: String,
    deviceId: String,
    deviceName: String,
    @Suppress("UNUSED_PARAMETER") forceConfigRefresh: Boolean = false,
  ): PostStartWatchdogResult {
    if (!IntegrityGuard.verifyOrExit(appContext)) {
      return PostStartWatchdogResult.DeviceBlocked(
        reason = "App signature / environment tamper detected.",
        tamperBan = true,
      )
    }
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    val isAdminNow = cachedOnlineSession != null
    val cfg = loadCachedGlobalConfig()
    val creds = resolveClientGatewayCreds(cfg)
      ?: return PostStartWatchdogResult.Unreachable("Gateway credentials unavailable.")

    val gateRes = VercelApiClient.verifyPreRun(
      rawUrl = creds.url,
      certPinsCsv = creds.pins,
      hmacSecret = creds.hmac,
      requestPass = creds.reqPass,
      deviceId = deviceId,
      deviceName = deviceName,
      mode = if (isVip) "VIP" else "FREE",
      vipKeyId = if (isVip) activeKey else "",
      apkCertSha256 = certSha,
      appVersion = BuildConfig.VERSION_NAME,
    )
    if (gateRes.capturedPinsCsv.isNotBlank()) {
      vaultStore.saveArmedVercelEndpoint(creds.url, gateRes.capturedPinsCsv)
    }
    if (gateRes.blocked && !isAdminNow) {
      val reason = gateRes.message.ifBlank { "This device is blocked by Admin." }
      vaultStore.saveBlockedStatus(true, reason)
      val isTamper = reason.contains("tamper", ignoreCase = true) ||
        reason.contains("crack", ignoreCase = true) ||
        gateRes.errorCode == "CERT_REJECTED"
      return PostStartWatchdogResult.DeviceBlocked(reason, tamperBan = isTamper)
    }
    if (!gateRes.ok && gateRes.errorCode in listOf("VIP_REVOKED", "VIP_EXPIRED", "VIP_NOT_BOUND", "VIP_REQUIRED")) {
      if (!isAdminNow) {
        clearLocalVipGrant()
        return PostStartWatchdogResult.VipInvalid(
          gateRes.message.ifBlank { "VIP license expired or revoked." },
        )
      }
    }
    if (!gateRes.ok) {
      return PostStartWatchdogResult.Unreachable(
        gateRes.message.ifBlank { "Gateway verification failed (${gateRes.errorCode})." },
      )
    }

    vaultStore.saveBlockedStatus(false, "")
    if (!isAdminNow && IntegrityGuard.isServerSyncedLockOnly(appContext)) {
      IntegrityGuard.clearServerSyncedLockOnUnblock(appContext)
    }
    vaultStore.markUserCheckedIn(isVip, BuildConfig.VERSION_NAME)
    applySyncedRemoteNotif(gateRes.notif)
    applySyncedAppBundle(gateRes.appSyncConfig, gateRes.appSyncPost)
    lastVercelCheckInMs = SystemClock.elapsedRealtime()
    lastVercelCheckInVip = isVip
    return PostStartWatchdogResult.VerifiedOk(gateRes.notif)
  }

  private fun generateRandomVipKey(rawPrefix: String = "ARIYAN"): String {
    val cleanPrefix = rawPrefix.trim()
      .uppercase()
      .filter { it in 'A'..'Z' || it in '0'..'9' }
      .take(12)
      .ifBlank { "ARIYAN" }
    val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    fun seg(n: Int) = buildString(n) {
      repeat(n) { append(alphabet[abs(random.nextInt()) % alphabet.length]) }
    }
    return "$cleanPrefix-${seg(4)}-${seg(4)}"
  }

  companion object {
    const val MAX_ADMIN_LOGIN_ATTEMPTS = 5
    val KEY_REGEX = Regex("^[a-zA-Z0-9_\\-]{4,64}$")
    val HEX64_REGEX = Regex("^[a-f0-9]{64}$")
    val ALERT_ID_REGEX = Regex("^[a-zA-Z0-9_\\-]{8,64}$")

    private const val PREFS_NAME = "admin_session_prefs_v5"
    private const val KEY_SESSION_ID = "session_id"
    private const val KEY_LIST_TOKEN = "list_token"
    private const val KEY_ADMIN_EMAIL = "admin_email"
    private const val KEY_PASS_VERSION = "password_version"
    private const val KEY_LOCKOUT_ATTEMPTS = "admin_lockout_attempts"
    private const val KEY_LOCKOUT_BLOCKED = "admin_lockout_blocked"
    private const val KEY_LOCKOUT_REASON = "admin_lockout_reason"
    private const val KEY_LOCAL_READ_ALERTS = "local_read_tamper_alerts"
    private const val KEY_LOCAL_DISMISSED_ALERTS = "local_dismissed_tamper_alerts"
    private const val KEY_PENDING_TAMPER_REASON = "pending_tamper_report_reason"

    private val bgTamperScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @SuppressLint("HardwareIds")
    fun computePersistentDeviceShieldId(context: Context): String {
      val existing = cachedDeviceShieldId
      if (existing.isNotEmpty()) return existing
      val appCtx = context.applicationContext
      val androidId = try {
        Settings.Secure.getString(appCtx.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
      } catch (_: Exception) {
        ""
      }
      val raw = listOf(
        androidId,
        appCtx.packageName,
        Build.BOARD.orEmpty(),
        Build.BRAND.orEmpty(),
        Build.DEVICE.orEmpty(),
        Build.HARDWARE.orEmpty(),
        Build.MANUFACTURER.orEmpty(),
        Build.MODEL.orEmpty(),
        Build.PRODUCT.orEmpty(),
        "A9X_V5_DEVICE",
      ).joinToString("|")
      val digest = MessageDigest.getInstance("SHA-256").digest(raw.toByteArray(Charsets.UTF_8))
      val computed = digest.joinToString("") { "%02x".format(it) }
      cachedDeviceShieldId = computed
      return computed
    }

    fun reportTamperBanAsync(context: Context, reason: String) {
      val appCtx = context.applicationContext
      bgTamperScope.launch {
        val deviceId = computePersistentDeviceShieldId(appCtx)
        val deviceName = "${Build.MANUFACTURER.orEmpty()} ${Build.MODEL.orEmpty()}".trim().ifBlank { "Android" }
        val delays = longArrayOf(0L, 1_500L, 4_000L)
        for (waitMs in delays) {
          if (waitMs > 0L) delay(waitMs)
          var reported = false
          try {
            val repo = VipAndPresenceRepository(appCtx)
            reported = repo.reportTamperBan(deviceId, repo.computeReadableDeviceName(), reason)
          } catch (_: Throwable) {
          }
          if (!reported) {
            try {
              val vaultStore = LocalVipVaultStore(appCtx)
              val cfg = vaultStore.loadCachedGlobalConfig()
              val (armedUrl, armedPins) = vaultStore.loadArmedVercelEndpoint()
              val vUrl = armedUrl.trim()
                .ifBlank { cfg.vercelApiUrl.trim() }
                .ifBlank { RuntimeVault.resolveEmbeddedVercelUrl(appCtx).orEmpty().trim() }
              val vPins = when {
                armedPins.isNotBlank() && armedUrl.trim() == vUrl -> armedPins
                cfg.vercelCertPins.isNotBlank() && cfg.vercelApiUrl.trim() == vUrl -> cfg.vercelCertPins.trim()
                else -> ""
              }
              if (vUrl.isNotBlank()) {
                val admEmail = RuntimeVault.resolveAdminEmail(appCtx)
                val builtin = RuntimeVault.resolveBuiltinGatewaySecrets(appCtx, admEmail)
                val draft = vaultStore.loadAdminVercelDraft(deviceId)
                val useBuiltin = builtin != null && (draft == null || draft.usingBuiltinPassport || draft.hmacSecret.isBlank())
                val hmac = if (useBuiltin) builtin!!.hmacSecret else draft?.hmacSecret.orEmpty().ifBlank { cfg.vercelHmacKey }.ifBlank { builtin?.hmacSecret.orEmpty() }
                val reqPass = if (useBuiltin) builtin!!.requestPass else draft?.requestPass.orEmpty().ifBlank { cfg.vercelRequestPass }.ifBlank { builtin?.requestPass.orEmpty() }
                if (hmac.isNotBlank() && reqPass.isNotBlank()) {
                  reported = VercelApiClient.reportCrackAttempt(
                    rawUrl = vUrl,
                    certPinsCsv = vPins,
                    hmacSecret = hmac,
                    requestPass = reqPass,
                    deviceId = deviceId,
                    deviceName = deviceName,
                    reason = reason,
                    apkCertSha256 = IntegrityGuard.getSigningCertSha256(appCtx),
                    appVersion = BuildConfig.VERSION_NAME,
                  )
                }
              }
            } catch (_: Throwable) {
            }
          }
          if (reported) break
        }
      }
    }

    private data class RamVaultSecretEntry(
      val isVip: Boolean,
      val deviceId: String,
      val keyId: String,
      val vaultVersion: Long,
      val secret: String,
      val fetchedAtElapsedMs: Long,
    )

    private const val RAM_SECRET_TTL_MS = 900_000L

    @Volatile
    private var cachedDeviceShieldId: String = ""

    @Volatile
    private var lastVercelCheckInMs: Long = 0L

    @Volatile
    private var lastVercelCheckInVip: Boolean? = null

    @Volatile
    private var ramVaultSecretCache: RamVaultSecretEntry? = null

    fun invalidateRamVaultSecretCache() {
      ramVaultSecretCache = null
    }

    fun sanitizeHttpUrl(raw: String): String {
      val trimmed = raw.trim().take(500)
      if (trimmed.isEmpty()) return ""
      val lower = trimmed.lowercase()
      return if (lower.startsWith("https://") || lower.startsWith("http://")) trimmed else ""
    }

    val LEGACY_COMPAT_OPTIONAL_CONFIG_KEYS: Set<String> = setOf(
      "groupJoinEnabled",
      "groupJoinTitle",
      "groupJoinMessage",
      "groupJoinUrl",
      "railwayRunnerUrl",
      "railwayRunnerImage",
      "railwayRunnerRepo",
    )

    fun stripLegacyOptionalConfigKeys(payload: MutableMap<String, Any>): MutableMap<String, Any> {
      return payload.filterKeys { it !in LEGACY_COMPAT_OPTIONAL_CONFIG_KEYS }.toMutableMap()
    }

    fun mergeAppUsersCumulative(
      existing: List<AppUserRecord>,
      incoming: List<AppUserRecord>,
    ): List<AppUserRecord> {
      data class MergedSlot(
        var record: AppUserRecord,
        var firstMs: Long,
        var lastMs: Long,
      )
      val map = LinkedHashMap<String, MergedSlot>(existing.size + incoming.size + 16)
      fun upsert(u: AppUserRecord) {
        val id = u.deviceId.ifBlank { u.id }.trim().lowercase()
        if (id.isEmpty()) return
        val curFirstMs = u.firstSeenAt?.toDate()?.time ?: 0L
        val curLastMs = u.lastSeenAt?.toDate()?.time ?: 0L
        val prevSlot = map[id]
        if (prevSlot == null) {
          map[id] = MergedSlot(
            record = u.copy(id = id, deviceId = id),
            firstMs = curFirstMs,
            lastMs = curLastMs,
          )
          return
        }
        val prev = prevSlot.record
        val prevFirstMs = prevSlot.firstMs
        val prevLastMs = prevSlot.lastMs
        val earliestFirst = when {
          prevFirstMs > 0L && curFirstMs > 0L -> if (curFirstMs < prevFirstMs) u.firstSeenAt else prev.firstSeenAt
          prevFirstMs > 0L -> prev.firstSeenAt
          else -> u.firstSeenAt
        }
        val bestFirstMs = when {
          prevFirstMs > 0L && curFirstMs > 0L -> minOf(prevFirstMs, curFirstMs)
          prevFirstMs > 0L -> prevFirstMs
          else -> curFirstMs
        }
        val incomingIsNewer = curLastMs >= prevLastMs
        val latest = if (incomingIsNewer) u else prev
        val older = if (incomingIsNewer) prev else u
        prevSlot.record = latest.copy(
          id = id,
          deviceId = id,
          deviceName = latest.deviceName.ifBlank { older.deviceName }.ifBlank { "Android Device" },
          appVersion = latest.appVersion.ifBlank { older.appVersion }.ifBlank { "5.0" },
          firstSeenAt = earliestFirst,
          lastSeenAt = if (incomingIsNewer) u.lastSeenAt ?: prev.lastSeenAt else prev.lastSeenAt,
        )
        prevSlot.firstMs = bestFirstMs
        prevSlot.lastMs = maxOf(prevLastMs, curLastMs)
      }
      existing.forEach(::upsert)
      incoming.forEach(::upsert)
      return map.values
        .sortedByDescending { if (it.lastMs > 0L) it.lastMs else it.firstMs }
        .map { it.record }
    }

    fun normalizePinnedCertHashesCsv(raw: String): String {
      return raw.split(',', ';', ' ', '\n')
        .map { it.trim().lowercase() }
        .filter { HEX64_REGEX.matches(it) }
        .distinct()
        .take(4)
        .joinToString(",")
    }
  }
}
