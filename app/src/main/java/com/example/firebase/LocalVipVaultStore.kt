package com.example.firebase

import android.content.Context
import android.os.SystemClock
import com.example.python.HardwareCryptoVault
import com.example.python.IntegrityGuard
import com.example.network.NetworkRouteMode
import com.example.network.NetworkRouteParser
import com.example.network.NetworkRouteSettings
import java.util.Date
import org.json.JSONArray
import org.json.JSONObject

data class SignedVipGrant(
  val keyId: String,
  val redeemedAtMs: Long,
  val expiresAtMs: Long,
  val durationHours: Long,
  val totalDurationSeconds: Long,
  val serverClockOffsetMs: Long,
  val anchorServerMs: Long,
  val anchorElapsedMs: Long,
)

data class RailwaySessionRecord(
  val apiToken: String = "",
  val accountEmail: String = "",
  val accountName: String = "",
  val userId: String = "",
  val projectId: String = "",
  val serviceId: String = "",
  val runnerUrl: String = "",
  val modulesReady: Boolean = false,
  val verifiedAtMs: Long = 0L,
)

class LocalVipVaultStore(context: Context) {
  private val appContext = context.applicationContext
  private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

  @Volatile
  private var lastWallTouchMs: Long = 0L

  init {
    purgeLegacyPlaintextVipPrefs()
    purgeDeviceArchivePasswordCaches()
  }

  private fun purgeLegacyPlaintextVipPrefs() {
    val hasLegacy = prefs.contains("grant_key") ||
      prefs.contains("grant_expires_ms") ||
      prefs.contains("grant_sig") ||
      prefs.contains(K_VERCEL_ARMED_URL) ||
      prefs.contains(K_VERCEL_ARMED_PINS)
    if (hasLegacy) {
      prefs.edit()
        .remove("grant_key")
        .remove("grant_redeemed_ms")
        .remove("grant_expires_ms")
        .remove("grant_duration_hours")
        .remove("grant_offset_ms")
        .remove("grant_anchor_server_ms")
        .remove("grant_anchor_elapsed_ms")
        .remove("grant_last_wall_ms")
        .remove("grant_sig")
        .remove(K_VERCEL_ARMED_URL)
        .remove(K_VERCEL_ARMED_PINS)
        .apply()
    }
  }

  private fun vaultAad(deviceId: String, slotName: String): String {
    val certSha = IntegrityGuard.getSigningCertSha256(appContext)
    return "${appContext.packageName}|$slotName|$certSha|$deviceId"
  }

  fun saveVipGrant(
    deviceId: String,
    keyId: String,
    redeemedAtMs: Long,
    expiresAtMs: Long,
    durationHours: Long,
    serverClockOffsetMs: Long,
    anchorServerMs: Long,
    anchorElapsedMs: Long,
  ): SignedVipGrant {
    val safeHours = durationHours.coerceIn(1L, MAX_VIP_HOURS)
    val maxAllowedSpanMs = safeHours * 3_600_000L + 60_000L
    val clampedExpiresAtMs = if (expiresAtMs > redeemedAtMs + maxAllowedSpanMs) {
      redeemedAtMs + safeHours * 3_600_000L
    } else {
      expiresAtMs
    }
    val nowWall = System.currentTimeMillis()
    val totalSec = safeHours * 3600L

    val json = JSONObject().apply {
      put("deviceId", deviceId)
      put("keyId", keyId)
      put("redeemedAtMs", redeemedAtMs)
      put("expiresAtMs", clampedExpiresAtMs)
      put("durationHours", safeHours)
      put("offsetMs", serverClockOffsetMs)
      put("anchorServerMs", anchorServerMs)
      put("anchorElapsedMs", anchorElapsedMs)
      put("lastWallMs", nowWall)
    }.toString()

    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_VIP_GRANT,
      aadString = vaultAad(deviceId, SLOT_VIP_GRANT),
      plainBytes = json.toByteArray(Charsets.UTF_8),
    )
    lastWallTouchMs = nowWall

    return SignedVipGrant(
      keyId = keyId,
      redeemedAtMs = redeemedAtMs,
      expiresAtMs = clampedExpiresAtMs,
      durationHours = safeHours,
      totalDurationSeconds = totalSec,
      serverClockOffsetMs = serverClockOffsetMs,
      anchorServerMs = anchorServerMs,
      anchorElapsedMs = anchorElapsedMs,
    )
  }

  fun loadValidVipGrant(deviceId: String): SignedVipGrant? {
    purgeLegacyPlaintextVipPrefs()
    val rawBytes = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_VIP_GRANT,
      aadString = vaultAad(deviceId, SLOT_VIP_GRANT),
    ) ?: return null

    return try {
      val jsonStr = String(rawBytes, Charsets.UTF_8)
      rawBytes.fill(0)
      val obj = JSONObject(jsonStr)
      val storedDeviceId = obj.optString("deviceId", "")
      val keyId = obj.optString("keyId", "")
      val redeemedAtMs = obj.optLong("redeemedAtMs", 0L)
      val expiresAtMs = obj.optLong("expiresAtMs", 0L)
      val durationHours = obj.optLong("durationHours", 0L)
      val storedWallMs = obj.optLong("lastWallMs", 0L)
      val savedOffset = obj.optLong("offsetMs", 0L)
      val savedAnchorServer = obj.optLong("anchorServerMs", 0L)
      val savedAnchorElapsed = obj.optLong("anchorElapsedMs", 0L)

      if (
        storedDeviceId != deviceId ||
        keyId.isBlank() ||
        redeemedAtMs <= 0L ||
        expiresAtMs <= redeemedAtMs ||
        durationHours !in 1L..MAX_VIP_HOURS
      ) {
        clearVipGrant()
        return null
      }

      val maxSpanMs = MAX_VIP_HOURS * 3_600_000L + 60_000L
      val grantedSpanMs = durationHours * 3_600_000L + 60_000L
      if ((expiresAtMs - redeemedAtMs) > maxSpanMs || (expiresAtMs - redeemedAtMs) > grantedSpanMs) {
        clearVipGrant()
        return null
      }

      val nowWall = System.currentTimeMillis()
      if (storedWallMs > 0L && nowWall + CLOCK_ROLLBACK_TOLERANCE_MS < storedWallMs) {
        clearVipGrant()
        return null
      }

      val currentElapsed = SystemClock.elapsedRealtime()
      val wallEstimate = nowWall + savedOffset
      val monotonicEstimate = if (
        savedAnchorServer > 0L &&
        savedAnchorElapsed > 0L &&
        currentElapsed >= savedAnchorElapsed
      ) {
        savedAnchorServer + (currentElapsed - savedAnchorElapsed)
      } else {
        0L
      }
      val effectiveNow = maxOf(wallEstimate, monotonicEstimate)
      val remainingMs = expiresAtMs - effectiveNow
      if (remainingMs <= 0L || remainingMs > maxSpanMs) {
        clearVipGrant()
        return null
      }

      if (nowWall - lastWallTouchMs > 60_000L && nowWall > storedWallMs) {
        lastWallTouchMs = nowWall
        obj.put("lastWallMs", nowWall)
        HardwareCryptoVault.writeSealedBytes(
          context = appContext,
          slotFileName = SLOT_VIP_GRANT,
          aadString = vaultAad(deviceId, SLOT_VIP_GRANT),
          plainBytes = obj.toString().toByteArray(Charsets.UTF_8),
        )
      }

      SignedVipGrant(
        keyId = keyId,
        redeemedAtMs = redeemedAtMs,
        expiresAtMs = expiresAtMs,
        durationHours = durationHours,
        totalDurationSeconds = durationHours * 3600L,
        serverClockOffsetMs = savedOffset,
        anchorServerMs = if (savedAnchorServer > 0L && currentElapsed >= savedAnchorElapsed) savedAnchorServer else effectiveNow,
        anchorElapsedMs = if (savedAnchorServer > 0L && currentElapsed >= savedAnchorElapsed) savedAnchorElapsed else currentElapsed,
      )
    } catch (_: Throwable) {
      clearVipGrant()
      null
    }
  }

  fun clearVipGrant() {
    purgeLegacyPlaintextVipPrefs()
    HardwareCryptoVault.deleteSlot(appContext, SLOT_VIP_GRANT)
    purgeDeviceArchivePasswordCaches()
  }

  fun purgeDeviceArchivePasswordCaches() {
    HardwareCryptoVault.deleteSlot(appContext, SLOT_FREE_ARCHIVE_SECRET)
    HardwareCryptoVault.deleteSlot(appContext, SLOT_VIP_ARCHIVE_SECRET)
  }

  fun saveAdminVercelDraft(deviceId: String, draft: VercelAdminSecrets) {
    if (deviceId.isBlank()) return
    val json = JSONObject().apply {
      put("endpointUrl", draft.endpointUrl.trim())
      put("certPinsCsv", draft.certPinsCsv.trim())
      put("hmacSecret", draft.hmacSecret.trim())
      put("requestPass", draft.requestPass.trim())
      put("adminSecret", draft.adminSecret.trim())
      put("masterKey", draft.masterKey.trim())
      put("usingBuiltinPassport", draft.usingBuiltinPassport)
      put("passportVersion", 2)
    }.toString()
    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_ADMIN_VERCEL_DRAFT,
      aadString = vaultAad(deviceId, SLOT_ADMIN_VERCEL_DRAFT),
      plainBytes = json.toByteArray(Charsets.UTF_8),
    )
  }

  fun loadAdminVercelDraft(deviceId: String): VercelAdminSecrets? {
    if (deviceId.isBlank()) return null
    val raw = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_ADMIN_VERCEL_DRAFT,
      aadString = vaultAad(deviceId, SLOT_ADMIN_VERCEL_DRAFT),
    ) ?: return null
    return try {
      val text = String(raw, Charsets.UTF_8)
      raw.fill(0)
      val obj = JSONObject(text)
      val passportVer = obj.optInt("passportVersion", 1)
      val certPins = obj.optString("certPinsCsv", "")
      // Automatically migrate legacy v1 unverified random drafts to v2 Built-in .so Hidden Passport
      val useBuiltin = if (passportVer < 2 && certPins.isBlank()) {
        true
      } else {
        obj.optBoolean("usingBuiltinPassport", true)
      }
      VercelAdminSecrets(
        endpointUrl = obj.optString("endpointUrl", ""),
        certPinsCsv = certPins,
        hmacSecret = obj.optString("hmacSecret", ""),
        requestPass = obj.optString("requestPass", ""),
        adminSecret = obj.optString("adminSecret", ""),
        masterKey = obj.optString("masterKey", ""),
        usingBuiltinPassport = useBuiltin,
      )
    } catch (_: Throwable) {
      null
    }
  }

  fun clearAdminVercelDraft() {
    HardwareCryptoVault.deleteSlot(appContext, SLOT_ADMIN_VERCEL_DRAFT)
  }

  fun saveRailwaySession(deviceId: String, session: RailwaySessionRecord) {
    if (deviceId.isBlank() || session.apiToken.isBlank()) return
    val json = JSONObject().apply {
      put("apiToken", session.apiToken.trim())
      put("accountEmail", session.accountEmail.trim())
      put("accountName", session.accountName.trim())
      put("userId", session.userId.trim())
      put("projectId", session.projectId.trim())
      put("serviceId", session.serviceId.trim())
      put("runnerUrl", session.runnerUrl.trim())
      put("modulesReady", session.modulesReady)
      put("verifiedAtMs", session.verifiedAtMs)
    }.toString()
    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_RAILWAY_SESSION,
      aadString = vaultAad(deviceId, SLOT_RAILWAY_SESSION),
      plainBytes = json.toByteArray(Charsets.UTF_8),
    )
  }

  fun loadRailwaySession(deviceId: String): RailwaySessionRecord? {
    if (deviceId.isBlank()) return null
    val raw = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_RAILWAY_SESSION,
      aadString = vaultAad(deviceId, SLOT_RAILWAY_SESSION),
    ) ?: return null
    return try {
      val text = String(raw, Charsets.UTF_8)
      raw.fill(0)
      val obj = JSONObject(text)
      val token = obj.optString("apiToken", "").trim()
      val runner = obj.optString("runnerUrl", "").trim()
      if (token.isBlank() || runner.isBlank()) return null
      RailwaySessionRecord(
        apiToken = token,
        accountEmail = obj.optString("accountEmail", ""),
        accountName = obj.optString("accountName", ""),
        userId = obj.optString("userId", ""),
        projectId = obj.optString("projectId", ""),
        serviceId = obj.optString("serviceId", ""),
        runnerUrl = runner,
        modulesReady = obj.optBoolean("modulesReady", false),
        verifiedAtMs = obj.optLong("verifiedAtMs", 0L),
      )
    } catch (_: Throwable) {
      null
    }
  }

  fun clearRailwaySession() {
    HardwareCryptoVault.deleteSlot(appContext, SLOT_RAILWAY_SESSION)
  }

  fun saveNetworkRouteSettings(deviceId: String, settings: NetworkRouteSettings) {
    if (deviceId.isBlank()) return
    val cleanProxy = if (settings.customProxyUrl.isNotBlank()) {
      NetworkRouteParser.normalizeProxyUrl(settings.customProxyUrl).ifBlank { settings.customProxyUrl.trim() }
    } else {
      ""
    }
    val json = JSONObject().apply {
      put("mode", settings.mode.wireValue)
      put("customProxyUrl", cleanProxy)
      put("explicitRouteV2", true)
    }.toString()
    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_NETWORK_ROUTE,
      aadString = vaultAad(deviceId, SLOT_NETWORK_ROUTE),
      plainBytes = json.toByteArray(Charsets.UTF_8),
    )
  }

  fun loadNetworkRouteSettings(deviceId: String): NetworkRouteSettings {
    if (deviceId.isBlank()) return NetworkRouteSettings()
    val raw = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_NETWORK_ROUTE,
      aadString = vaultAad(deviceId, SLOT_NETWORK_ROUTE),
    ) ?: return NetworkRouteSettings()
    return try {
      val text = String(raw, Charsets.UTF_8)
      raw.fill(0)
      val obj = JSONObject(text)
      val explicitV2 = obj.optBoolean("explicitRouteV2", false)
      val parsedMode = NetworkRouteMode.fromWire(obj.optString("mode", NetworkRouteMode.DIRECT_ASIA.wireValue))
      val effectiveMode = if (explicitV2 || parsedMode == NetworkRouteMode.CUSTOM_PROXY) {
        parsedMode
      } else {
        NetworkRouteMode.DIRECT_ASIA
      }
      NetworkRouteSettings(
        mode = effectiveMode,
        customProxyUrl = obj.optString("customProxyUrl", ""),
      )
    } catch (_: Throwable) {
      NetworkRouteSettings()
    }
  }

  fun saveGlobalConfig(config: GlobalAppConfigRecord) {
    val obj = JSONObject().apply {
      put("maintenanceMode", config.maintenanceMode)
      put("maintenanceMessage", config.maintenanceMessage)
      put("vipOnlyLaunch", config.vipOnlyLaunch)
      put("terminalInputLocked", config.terminalInputLocked)
      put("blockNewRedemptions", config.blockNewRedemptions)
      put("allowDismissUpdate", config.allowDismissUpdate)
      put("forceUpdateTitle", config.forceUpdateTitle)
      put("announcement", config.announcement)
      put("bannerAccent", config.bannerAccent)
      put("notifEnabled", config.notifEnabled)
      put("notifTitle", config.notifTitle)
      put("notifMessage", config.notifMessage)
      put("notifAccent", config.notifAccent)
      put("groupJoinEnabled", config.groupJoinEnabled)
      put("groupJoinTitle", config.groupJoinTitle)
      put("groupJoinMessage", config.groupJoinMessage)
      put("groupJoinUrl", config.groupJoinUrl)
      put("forceUpdateUrl", config.forceUpdateUrl)
      put("supportUrl", config.supportUrl)
      put("channelUrl", config.channelUrl)
      put("appTitleOverride", config.appTitleOverride)
      put("appSubtitleOverride", config.appSubtitleOverride)
      put("terminalFontSizeSp", config.terminalFontSizeSp)
      put("maxTerminalLines", config.maxTerminalLines)
      put("autoClearTopLogs", config.autoClearTopLogs)
      put("terminalLineSpacing", config.terminalLineSpacing)
      put("showLineNumbers", config.showLineNumbers)
      put("terminalWordWrap", config.terminalWordWrap)
      put("showCopyLogBtn", config.showCopyLogBtn)
      put("confirmDeleteAccount", config.confirmDeleteAccount)
      put("lightingMode", config.lightingMode)
      put("vipWingsEnabled", config.vipWingsEnabled)
      put("vipWelcomeNote", config.vipWelcomeNote)
      put("macro1Label", config.macro1Label)
      put("macro1Command", config.macro1Command)
      put("macro2Label", config.macro2Label)
      put("macro2Command", config.macro2Command)
      put("showLiveCounter", config.showLiveCounter)
      put("allowFloatingWindow", config.allowFloatingWindow)
      put("showQuickMacros", config.showQuickMacros)
      put("showDeleteAccountBtn", config.showDeleteAccountBtn)
      put("autoScrollTerminal", config.autoScrollTerminal)
      put("autoClearOnRestart", config.autoClearOnRestart)
      put("compactHeaderMode", config.compactHeaderMode)
      put("freeVaultVersion", config.freeVaultVersion)
      put("vipVaultVersion", config.vipVaultVersion)
      put("minAppVersionCode", config.minAppVersionCode)
    }
    val secretJson = JSONObject().apply {
      put("pinnedCertHashes", config.pinnedCertHashes)
      put("vercelApiUrl", config.vercelApiUrl)
      put("vercelCertPins", config.vercelCertPins)
      put("vercelHmacKey", config.vercelHmacKey)
      put("vercelRequestPass", config.vercelRequestPass)
      put("railwayRunnerUrl", config.railwayRunnerUrl)
      put("railwayRunnerImage", config.railwayRunnerImage)
      put("railwayRunnerRepo", config.railwayRunnerRepo)
    }.toString()
    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_GLOBAL_CONFIG_SECRETS,
      aadString = vaultAad("cfg_v7", SLOT_GLOBAL_CONFIG_SECRETS),
      plainBytes = secretJson.toByteArray(Charsets.UTF_8),
    )
    prefs.edit()
      .putString(K_CONFIG_JSON, obj.toString())
      .putLong(K_CONFIG_FETCHED_MS, System.currentTimeMillis())
      .remove(K_VERCEL_ARMED_URL)
      .remove(K_VERCEL_ARMED_PINS)
      .apply()
    if (config.vercelApiUrl.isNotBlank()) {
      saveArmedVercelEndpoint(config.vercelApiUrl, config.vercelCertPins)
    }
  }

  private fun readArmedVercelPairLocked(): Pair<String, String> {
    val raw = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_ARMED_VERCEL,
      aadString = vaultAad("armed_v7", SLOT_ARMED_VERCEL),
    ) ?: return "" to ""
    return try {
      val text = String(raw, Charsets.UTF_8)
      raw.fill(0)
      val obj = JSONObject(text)
      obj.optString("url", "").trim() to obj.optString("pins", "").trim()
    } catch (_: Throwable) {
      "" to ""
    }
  }

  fun saveArmedVercelEndpoint(url: String, certPinsCsv: String = "") {
    val cleanUrl = url.trim()
    val cleanPins = certPinsCsv.trim()
    if (cleanUrl.isBlank()) return
    val (_, prevPins) = readArmedVercelPairLocked()
    val effPins = cleanPins.ifBlank { prevPins }
    val json = JSONObject().apply {
      put("url", cleanUrl)
      put("pins", effPins)
    }.toString()
    HardwareCryptoVault.writeSealedBytes(
      context = appContext,
      slotFileName = SLOT_ARMED_VERCEL,
      aadString = vaultAad("armed_v7", SLOT_ARMED_VERCEL),
      plainBytes = json.toByteArray(Charsets.UTF_8),
    )
    if (prefs.contains(K_VERCEL_ARMED_URL) || prefs.contains(K_VERCEL_ARMED_PINS)) {
      prefs.edit().remove(K_VERCEL_ARMED_URL).remove(K_VERCEL_ARMED_PINS).apply()
    }
  }

  fun loadArmedVercelEndpoint(): Pair<String, String> {
    val cfg = loadCachedGlobalConfig()
    val (savedUrl, savedPins) = readArmedVercelPairLocked()
    val url = savedUrl.ifBlank { cfg.vercelApiUrl.trim() }
    val pins = when {
      savedPins.isNotBlank() && (savedUrl.isBlank() || savedUrl == url) -> savedPins
      cfg.vercelCertPins.isNotBlank() && (cfg.vercelApiUrl.trim().isBlank() || cfg.vercelApiUrl.trim() == url) -> cfg.vercelCertPins.trim()
      else -> ""
    }
    return url to pins
  }

  fun isWatchdogCooldownActive(
    isVip: Boolean,
    nowElapsedMs: Long = SystemClock.elapsedRealtime(),
    nowWallMs: Long = System.currentTimeMillis(),
  ): Boolean {
    val savedElapsed = prefs.getLong(K_WATCHDOG_PASS_ELAPSED_MS, 0L)
    val savedWall = prefs.getLong(K_WATCHDOG_PASS_WALL_MS, 0L)
    val savedVip = prefs.getBoolean(K_WATCHDOG_PASS_VIP, false)
    if (savedElapsed <= 0L || savedWall <= 0L || savedVip != isVip) return false
    if (nowWallMs + 15_000L < savedWall) return false
    if (nowElapsedMs < savedElapsed) return false
    val elapsedDelta = nowElapsedMs - savedElapsed
    val wallDelta = nowWallMs - savedWall
    return elapsedDelta in 0L until WATCHDOG_COOLDOWN_MS && wallDelta in 0L until WATCHDOG_COOLDOWN_MS
  }

  fun markWatchdogPassed(
    isVip: Boolean,
    nowElapsedMs: Long = SystemClock.elapsedRealtime(),
    nowWallMs: Long = System.currentTimeMillis(),
  ) {
    prefs.edit()
      .putLong(K_WATCHDOG_PASS_ELAPSED_MS, nowElapsedMs)
      .putLong(K_WATCHDOG_PASS_WALL_MS, nowWallMs)
      .putBoolean(K_WATCHDOG_PASS_VIP, isVip)
      .apply()
  }

  fun clearWatchdogCooldown() {
    prefs.edit()
      .remove(K_WATCHDOG_PASS_ELAPSED_MS)
      .remove(K_WATCHDOG_PASS_WALL_MS)
      .remove(K_WATCHDOG_PASS_VIP)
      .apply()
  }

  fun loadCachedGlobalConfig(): GlobalAppConfigRecord {
    val secretRaw = HardwareCryptoVault.readSealedBytes(
      context = appContext,
      slotFileName = SLOT_GLOBAL_CONFIG_SECRETS,
      aadString = vaultAad("cfg_v7", SLOT_GLOBAL_CONFIG_SECRETS),
    )
    val secretObj = if (secretRaw != null) {
      try {
        val txt = String(secretRaw, Charsets.UTF_8)
        secretRaw.fill(0)
        JSONObject(txt)
      } catch (_: Throwable) {
        null
      }
    } else {
      null
    }
    val raw = prefs.getString(K_CONFIG_JSON, null)
    if (raw == null && secretObj == null) return GlobalAppConfigRecord()
    return try {
      val obj = if (raw != null) JSONObject(raw) else JSONObject()
      val sObj = secretObj ?: obj
      GlobalAppConfigRecord(
        maintenanceMode = obj.optBoolean("maintenanceMode", false),
        maintenanceMessage = obj.optString("maintenanceMessage", ""),
        vipOnlyLaunch = obj.optBoolean("vipOnlyLaunch", false),
        terminalInputLocked = obj.optBoolean("terminalInputLocked", false),
        blockNewRedemptions = obj.optBoolean("blockNewRedemptions", false),
        allowDismissUpdate = obj.optBoolean("allowDismissUpdate", true),
        forceUpdateTitle = obj.optString("forceUpdateTitle", ""),
        announcement = obj.optString("announcement", ""),
        bannerAccent = obj.optString("bannerAccent", "GOLD"),
        notifEnabled = obj.optBoolean("notifEnabled", false),
        notifTitle = obj.optString("notifTitle", ""),
        notifMessage = obj.optString("notifMessage", ""),
        notifAccent = obj.optString("notifAccent", "CYAN"),
        groupJoinEnabled = obj.optBoolean("groupJoinEnabled", false),
        groupJoinTitle = obj.optString("groupJoinTitle", "Join Official Group"),
        groupJoinMessage = obj.optString("groupJoinMessage", ""),
        groupJoinUrl = obj.optString("groupJoinUrl", ""),
        forceUpdateUrl = obj.optString("forceUpdateUrl", ""),
        supportUrl = obj.optString("supportUrl", ""),
        channelUrl = obj.optString("channelUrl", ""),
        appTitleOverride = obj.optString("appTitleOverride", ""),
        appSubtitleOverride = obj.optString("appSubtitleOverride", ""),
        terminalFontSizeSp = obj.optInt("terminalFontSizeSp", 9).coerceIn(8, 16),
        maxTerminalLines = obj.optInt("maxTerminalLines", 120).coerceIn(60, 2000),
        autoClearTopLogs = obj.optBoolean("autoClearTopLogs", true),
        terminalLineSpacing = obj.optString("terminalLineSpacing", "NORMAL"),
        showLineNumbers = obj.optBoolean("showLineNumbers", false),
        terminalWordWrap = obj.optBoolean("terminalWordWrap", false),
        showCopyLogBtn = obj.optBoolean("showCopyLogBtn", true),
        confirmDeleteAccount = obj.optBoolean("confirmDeleteAccount", true),
        lightingMode = obj.optString("lightingMode", "STANDARD"),
        vipWingsEnabled = obj.optBoolean("vipWingsEnabled", true),
        vipWelcomeNote = obj.optString("vipWelcomeNote", ""),
        macro1Label = obj.optString("macro1Label", "Input 1"),
        macro1Command = obj.optString("macro1Command", "1"),
        macro2Label = obj.optString("macro2Label", "Input 2"),
        macro2Command = obj.optString("macro2Command", "2"),
        showLiveCounter = obj.optBoolean("showLiveCounter", false),
        allowFloatingWindow = obj.optBoolean("allowFloatingWindow", true),
        showQuickMacros = obj.optBoolean("showQuickMacros", true),
        showDeleteAccountBtn = obj.optBoolean("showDeleteAccountBtn", true),
        autoScrollTerminal = obj.optBoolean("autoScrollTerminal", true),
        autoClearOnRestart = obj.optBoolean("autoClearOnRestart", false),
        compactHeaderMode = obj.optBoolean("compactHeaderMode", false),
        freeVaultVersion = obj.optLong("freeVaultVersion", 0L).coerceAtLeast(0L),
        vipVaultVersion = obj.optLong("vipVaultVersion", 0L).coerceAtLeast(0L),
        pinnedCertHashes = sObj.optString("pinnedCertHashes", ""),
        vercelApiUrl = sObj.optString("vercelApiUrl", ""),
        vercelCertPins = sObj.optString("vercelCertPins", ""),
        vercelHmacKey = sObj.optString("vercelHmacKey", ""),
        vercelRequestPass = sObj.optString("vercelRequestPass", ""),
        railwayRunnerUrl = sObj.optString("railwayRunnerUrl", ""),
        railwayRunnerImage = sObj.optString("railwayRunnerImage", ""),
        railwayRunnerRepo = sObj.optString("railwayRunnerRepo", ""),
        minAppVersionCode = obj.optInt("minAppVersionCode", 5).coerceAtLeast(5),
      )
    } catch (_: Exception) {
      GlobalAppConfigRecord()
    }
  }

  fun isConfigCacheFresh(ttlMs: Long = CONFIG_TTL_MS): Boolean {
    val ts = prefs.getLong(K_CONFIG_FETCHED_MS, 0L)
    return ts > 0L && (System.currentTimeMillis() - ts) in 0L..ttlMs
  }

  fun saveDismissedNotifSignature(signature: String) {
    prefs.edit().putString(K_DISMISSED_NOTIF_SIG, signature.trim()).apply()
  }

  fun loadDismissedNotifSignature(): String? {
    return prefs.getString(K_DISMISSED_NOTIF_SIG, null)?.takeIf { it.isNotBlank() }
  }

  fun saveVipFreePost(post: VipFreePostRecord) {
    val obj = JSONObject().apply {
      put("enabled", post.enabled)
      put("title", post.title)
      put("content", post.content)
      put("linkUrl", post.linkUrl)
    }
    prefs.edit()
      .putString(K_POST_JSON, obj.toString())
      .putLong(K_POST_FETCHED_MS, System.currentTimeMillis())
      .apply()
  }

  fun loadCachedVipFreePost(): VipFreePostRecord {
    val raw = prefs.getString(K_POST_JSON, null) ?: return VipFreePostRecord()
    return try {
      val obj = JSONObject(raw)
      VipFreePostRecord(
        enabled = obj.optBoolean("enabled", false),
        title = obj.optString("title", "vip key free"),
        content = obj.optString("content", ""),
        linkUrl = obj.optString("linkUrl", ""),
      )
    } catch (_: Exception) {
      VipFreePostRecord()
    }
  }

  fun isPostCacheFresh(ttlMs: Long = POST_TTL_MS): Boolean {
    val ts = prefs.getLong(K_POST_FETCHED_MS, 0L)
    return ts > 0L && (System.currentTimeMillis() - ts) in 0L..ttlMs
  }

  fun saveBlockedStatus(blocked: Boolean, reason: String) {
    prefs.edit()
      .putBoolean(K_BLOCKED_FLAG, blocked)
      .putString(K_BLOCKED_REASON, reason.take(200))
      .putLong(K_BLOCKED_FETCHED_MS, System.currentTimeMillis())
      .apply()
  }

  fun loadCachedBlockedStatus(): Pair<Boolean, String> {
    return prefs.getBoolean(K_BLOCKED_FLAG, false) to prefs.getString(K_BLOCKED_REASON, "").orEmpty()
  }

  fun isBlockedCacheFresh(ttlMs: Long = BLOCKED_TTL_MS): Boolean {
    val ts = prefs.getLong(K_BLOCKED_FETCHED_MS, 0L)
    return ts > 0L && (System.currentTimeMillis() - ts) in 0L..ttlMs
  }

  fun shouldCheckInUser(vipActive: Boolean, appVersion: String): Boolean {
    val lastCheckIn = prefs.getLong(K_USER_CHECKIN_MS, 0L)
    val lastVip = prefs.getBoolean(K_USER_CHECKIN_VIP, false)
    val lastVer = prefs.getString(K_USER_CHECKIN_VER, "").orEmpty()
    if (lastCheckIn <= 0L) return true
    if (lastVip != vipActive || lastVer != appVersion) return true
    val age = System.currentTimeMillis() - lastCheckIn
    return age !in 0L..USER_CHECKIN_TTL_MS
  }

  fun markUserCheckedIn(vipActive: Boolean, appVersion: String) {
    prefs.edit()
      .putLong(K_USER_CHECKIN_MS, System.currentTimeMillis())
      .putBoolean(K_USER_CHECKIN_VIP, vipActive)
      .putString(K_USER_CHECKIN_VER, appVersion)
      .apply()
  }

  fun saveUserDirectory(users: List<AppUserRecord>): Long {
    val nowMs = System.currentTimeMillis()
    val arr = JSONArray()
    users.forEach { user ->
      arr.put(
        JSONObject().apply {
          put("id", user.id.ifBlank { user.deviceId })
          put("deviceId", user.deviceId.ifBlank { user.id })
          put("deviceName", user.deviceName)
          put("appVersion", user.appVersion)
          put("vipActive", user.vipActive)
          put("firstSeenMs", user.firstSeenAt?.toDate()?.time ?: 0L)
          put("lastSeenMs", user.lastSeenAt?.toDate()?.time ?: 0L)
        },
      )
    }
    prefs.edit()
      .putString(K_USERS_DIR_JSON, arr.toString())
      .putLong(K_USERS_DIR_FETCHED_MS, nowMs)
      .apply()
    return nowMs
  }

  fun loadCachedUserDirectory(): List<AppUserRecord> {
    val raw = prefs.getString(K_USERS_DIR_JSON, null) ?: return emptyList()
    return try {
      val arr = JSONArray(raw)
      buildList {
        for (i in 0 until arr.length()) {
          val obj = arr.optJSONObject(i) ?: continue
          val devId = obj.optString("deviceId", "")
          if (devId.isBlank()) continue
          val firstMs = obj.optLong("firstSeenMs", 0L)
          val lastMs = obj.optLong("lastSeenMs", 0L)
          add(
            AppUserRecord(
              id = obj.optString("id", devId),
              deviceId = devId,
              deviceName = obj.optString("deviceName", "Android Device"),
              appVersion = obj.optString("appVersion", "5.0"),
              vipActive = obj.optBoolean("vipActive", false),
              firstSeenAt = if (firstMs > 0L) AppTimestamp(Date(firstMs)) else null,
              lastSeenAt = if (lastMs > 0L) AppTimestamp(Date(lastMs)) else null,
            ),
          )
        }
      }
    } catch (_: Exception) {
      emptyList()
    }
  }

  fun getUserDirectoryCachedAtMs(): Long = prefs.getLong(K_USERS_DIR_FETCHED_MS, 0L)

  fun isUserDirectoryCacheFresh(ttlMs: Long = USER_DIRECTORY_TTL_MS): Boolean {
    val ts = prefs.getLong(K_USERS_DIR_FETCHED_MS, 0L)
    return ts > 0L && (System.currentTimeMillis() - ts) in 0L..ttlMs
  }

  companion object {
    const val MAX_VIP_HOURS = 720L

    private const val PREFS_NAME = "vip_grant_v5_prefs"
    private const val SLOT_VIP_GRANT = "g_s5.bin"
    private const val SLOT_FREE_ARCHIVE_SECRET = "f_s5.bin"
    private const val SLOT_VIP_ARCHIVE_SECRET = "v_s5.bin"
    private const val SLOT_ADMIN_VERCEL_DRAFT = "av5_d.bin"
    private const val SLOT_RAILWAY_SESSION = "rw5_s.bin"
    private const val SLOT_NETWORK_ROUTE = "nr_s7.bin"
    private const val SLOT_GLOBAL_CONFIG_SECRETS = "gc7_s.bin"
    private const val SLOT_ARMED_VERCEL = "av7_e.bin"

    private const val K_CONFIG_JSON = "cached_config_json"
    private const val K_CONFIG_FETCHED_MS = "cached_config_ms"
    private const val K_POST_JSON = "cached_post_json"
    private const val K_POST_FETCHED_MS = "cached_post_ms"
    private const val K_BLOCKED_FLAG = "cached_blocked"
    private const val K_BLOCKED_REASON = "cached_blocked_reason"
    private const val K_BLOCKED_FETCHED_MS = "cached_blocked_ms"

    private const val K_USER_CHECKIN_MS = "user_checkin_ms"
    private const val K_USER_CHECKIN_VIP = "user_checkin_vip"
    private const val K_USER_CHECKIN_VER = "user_checkin_ver"
    private const val K_USERS_DIR_JSON = "cached_users_dir_json"
    private const val K_USERS_DIR_FETCHED_MS = "cached_users_dir_ms"
    private const val K_VERCEL_ARMED_URL = "armed_vercel_url"
    private const val K_VERCEL_ARMED_PINS = "armed_vercel_pins"
    private const val K_WATCHDOG_PASS_ELAPSED_MS = "watchdog_pass_elapsed_ms"
    private const val K_WATCHDOG_PASS_WALL_MS = "watchdog_pass_wall_ms"
    private const val K_WATCHDOG_PASS_VIP = "watchdog_pass_vip"
    private const val K_DISMISSED_NOTIF_SIG = "dismissed_notif_sig"

    const val CONFIG_TTL_MS = 9_000_000L
    const val POST_TTL_MS = 9_000_000L
    const val BLOCKED_TTL_MS = 9_000_000L
    const val USER_DIRECTORY_TTL_MS = 9_000_000L
    const val USER_CHECKIN_TTL_MS = 24L * 3_600_000L
    const val WATCHDOG_COOLDOWN_MS = 50L * 60_000L
    private const val CLOCK_ROLLBACK_TOLERANCE_MS = 180_000L
  }
}
