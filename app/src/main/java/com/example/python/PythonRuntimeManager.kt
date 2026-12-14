package com.example.python

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.provider.Settings
import androidx.annotation.Keep
import androidx.core.content.ContextCompat
import com.chaquo.python.Python
import com.chaquo.python.android.AndroidPlatform
import com.example.firebase.LocalVipVaultStore
import com.example.firebase.RuntimeSecretResolution
import com.example.firebase.VipAndPresenceRepository
import com.example.security.NativeShieldBridge
import com.example.service.PythonRunnerService
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.ZipInputStream
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.runBlocking
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request

enum class RunnerStatus {
  IDLE,
  INSTALLING,
  RUNNING,
  STOPPED,
  ERROR,
}

enum class PackageInstallStatus {
  IDLE,
  CHECKING,
  INSTALLING,
  READY,
  ERROR,
}

object PythonRuntimeManager {
  private val terminalBuffer = TerminalBuffer(maxLines = 120, autoClearEnabled = true)
  private val controlExecutor = Executors.newCachedThreadPool()
  private val uiFlushExecutor = Executors.newSingleThreadScheduledExecutor()
  private val bufferDirty = AtomicBoolean(false)
  private val flushScheduled = AtomicBoolean(false)
  private val lastFlushedRevision = AtomicLong(-1L)
  private val sessionActive = AtomicBoolean(false)
  private val localStopRequested = AtomicBoolean(false)
  private val sessionTokenGen = AtomicLong(0L)
  private val activeSessionToken = AtomicLong(0L)
  private val cancelledSessionToken = AtomicLong(0L)
  private val pythonWarmUpLock = Any()

  private val payloadClient: OkHttpClient by lazy {
    OkHttpClient.Builder()
      .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
      .connectTimeout(12L, TimeUnit.SECONDS)
      .readTimeout(24L, TimeUnit.SECONDS)
      .callTimeout(30L, TimeUnit.SECONDS)
      .build()
  }

  private val _runnerStatus = MutableStateFlow(RunnerStatus.IDLE)
  val runnerStatus: StateFlow<RunnerStatus> = _runnerStatus.asStateFlow()

  private val _statusDetail = MutableStateFlow("Ready")
  val statusDetail: StateFlow<String> = _statusDetail.asStateFlow()

  // Python 3.11 + required packages are pre-bundled natively on-device inside the APK via Chaquopy.
  private val _packageInstallStatus = MutableStateFlow(PackageInstallStatus.READY)
  val packageInstallStatus: StateFlow<PackageInstallStatus> = _packageInstallStatus.asStateFlow()

  private val _packageProgressText = MutableStateFlow("Local Python engine ready")
  val packageProgressText: StateFlow<String> = _packageProgressText.asStateFlow()

  private val _packageProgressFraction = MutableStateFlow(1f)
  val packageProgressFraction: StateFlow<Float> = _packageProgressFraction.asStateFlow()

  private val _packageErrorDetail = MutableStateFlow("")
  val packageErrorDetail: StateFlow<String> = _packageErrorDetail.asStateFlow()

  private val _terminalLines = MutableStateFlow<List<TerminalLine>>(emptyList())
  val terminalLines: StateFlow<List<TerminalLine>> = _terminalLines.asStateFlow()

  private val _isBackgroundActive = MutableStateFlow(false)
  val isBackgroundActive: StateFlow<Boolean> = _isBackgroundActive.asStateFlow()

  private val _isOverlayVisible = MutableStateFlow(false)
  val isOverlayVisible: StateFlow<Boolean> = _isOverlayVisible.asStateFlow()

  private val _floatingModeEnabled = MutableStateFlow(true)
  val floatingModeEnabled: StateFlow<Boolean> = _floatingModeEnabled.asStateFlow()

  private val _sessionStartMillis = MutableStateFlow<Long?>(null)
  val sessionStartMillis: StateFlow<Long?> = _sessionStartMillis.asStateFlow()

  private val _updateTelegramUrl = MutableStateFlow<String?>(null)
  val updateTelegramUrl: StateFlow<String?> = _updateTelegramUrl.asStateFlow()

  private val _isVipActive = MutableStateFlow(false)
  val isVipActive: StateFlow<Boolean> = _isVipActive.asStateFlow()

  @Keep
  private class LocalOutputSink(
    private val token: Long,
    private val onStartedCallback: () -> Unit,
  ) {
    @Keep
    fun onStarted() {
      if (activeSessionToken.get() == token && cancelledSessionToken.get() != token) {
        onStartedCallback()
      }
    }

    @Keep
    fun onOutput(chunk: String) {
      if (activeSessionToken.get() == token && chunk.isNotEmpty()) {
        appendRawOutput(chunk)
      }
    }
  }

  fun warmUpPythonRuntime(context: Context) {
    val appCtx = context.applicationContext
    if (NativeShieldBridge.isRobolectricHost()) return
    synchronized(pythonWarmUpLock) {
      runCatching {
        if (!Python.isStarted()) {
          Python.start(AndroidPlatform(appCtx))
        }
        Python.getInstance().getModule("a9x_local_engine")
      }
    }
  }

  private val vipAccessGranted = AtomicBoolean(false)
  private val processSealKey: ByteArray = ByteArray(32).apply { SecureRandom().nextBytes(this) }
  @Volatile private var vipExpiresAtServerMs: Long = 0L
  @Volatile private var vipClockOffsetMs: Long = 0L
  @Volatile private var vipAnchorServerMs: Long = 0L
  @Volatile private var vipAnchorElapsedMs: Long = 0L
  @Volatile private var vipKeyIdBound: String = ""
  @Volatile private var vipRuntimeSeal: ByteArray = ByteArray(0)

  private fun computeVipSeal(
    active: Boolean,
    keyId: String,
    expiresAtServerMs: Long,
    serverClockOffsetMs: Long,
    anchorServerMs: Long,
    anchorElapsedMs: Long,
  ): ByteArray {
    val payload = "$active|$keyId|$expiresAtServerMs|$serverClockOffsetMs|$anchorServerMs|$anchorElapsedMs"
      .toByteArray(Charsets.UTF_8)
    return Mac.getInstance("HmacSHA256").run {
      init(SecretKeySpec(processSealKey, "HmacSHA256"))
      doFinal(payload)
    }
  }

  fun setVipAccessGrant(
    active: Boolean,
    expiresAtServerMs: Long,
    serverClockOffsetMs: Long,
    anchorServerMs: Long = 0L,
    anchorElapsedMs: Long = SystemClock.elapsedRealtime(),
    vipKeyId: String = "",
  ) {
    vipExpiresAtServerMs = if (active) expiresAtServerMs else 0L
    vipClockOffsetMs = if (active) serverClockOffsetMs else 0L
    vipAnchorServerMs = if (active) anchorServerMs else 0L
    vipAnchorElapsedMs = if (active) anchorElapsedMs else 0L
    vipKeyIdBound = if (active) vipKeyId.trim() else ""
    vipAccessGranted.set(active)
    vipRuntimeSeal = if (active) {
      computeVipSeal(
        active = true,
        keyId = vipKeyIdBound,
        expiresAtServerMs = vipExpiresAtServerMs,
        serverClockOffsetMs = vipClockOffsetMs,
        anchorServerMs = vipAnchorServerMs,
        anchorElapsedMs = vipAnchorElapsedMs,
      )
    } else {
      ByteArray(0)
    }
    _isVipActive.value = active && isVipLaunchPermitted()
  }

  private fun computeEffectiveVipNowMs(): Long {
    val wallEstimate = System.currentTimeMillis() + vipClockOffsetMs
    val monotonicEstimate = if (vipAnchorServerMs > 0L && vipAnchorElapsedMs > 0L) {
      val delta = (SystemClock.elapsedRealtime() - vipAnchorElapsedMs).coerceAtLeast(0L)
      vipAnchorServerMs + delta
    } else {
      0L
    }
    return maxOf(wallEstimate, monotonicEstimate)
  }

  private fun isVipOverThirtyDayLimit(): Boolean {
    if (!vipAccessGranted.get() || vipExpiresAtServerMs <= 0L) return false
    val effectiveNow = computeEffectiveVipNowMs()
    val maxAllowedEndMs = effectiveNow + (LocalVipVaultStore.MAX_VIP_HOURS * 3_600_000L) + 120_000L
    return vipExpiresAtServerMs > maxAllowedEndMs
  }

  fun isVipLaunchPermitted(): Boolean {
    if (!vipAccessGranted.get() || vipRuntimeSeal.size != 32) {
      if (_isVipActive.value) _isVipActive.value = false
      return false
    }
    val expectedSeal = computeVipSeal(
      active = true,
      keyId = vipKeyIdBound,
      expiresAtServerMs = vipExpiresAtServerMs,
      serverClockOffsetMs = vipClockOffsetMs,
      anchorServerMs = vipAnchorServerMs,
      anchorElapsedMs = vipAnchorElapsedMs,
    )
    if (!MessageDigest.isEqual(vipRuntimeSeal, expectedSeal)) {
      vipAccessGranted.set(false)
      vipRuntimeSeal = ByteArray(0)
      _isVipActive.value = false
      return false
    }
    val effectiveNow = computeEffectiveVipNowMs()
    val maxAllowedEndMs = effectiveNow + (LocalVipVaultStore.MAX_VIP_HOURS * 3_600_000L) + 120_000L
    if (vipExpiresAtServerMs > 0L && effectiveNow < vipExpiresAtServerMs && vipExpiresAtServerMs <= maxAllowedEndMs) {
      if (!_isVipActive.value) _isVipActive.value = true
      return true
    }
    vipAccessGranted.set(false)
    vipRuntimeSeal = ByteArray(0)
    _isVipActive.value = false
    return false
  }

  init {
    appendSystemLine("\u001B[38;5;51mTerminal Ready\u001B[0m — Tap \u001B[38;5;46mSTART\u001B[0m.")
  }

  private val pathLeakRegex = Regex(
    "/data/(?:user/\\d+|data)/[^/\\s\"'<>:]+(?:/(?:no_backup|code_cache|files|cache)(?:/\\.[^/\\s\"'<>:]+)*)?",
  )
  private val storageLeakRegex = Regex("/storage/emulated/\\d+/[^\\s\"'<>:]+")
  private val internalHostLeakRegex = Regex(
    "https?://(?:[A-Za-z0-9-]+\\.vercel\\.app|raw\\.githubusercontent\\.com)[^\\s\"'<>]*",
    RegexOption.IGNORE_CASE,
  )

  private fun scrubPathLeaks(text: String): String {
    var safe = text
    if (safe.contains("/data/")) {
      safe = pathLeakRegex.replace(safe, "~/app")
    }
    if (safe.contains("/storage/")) {
      safe = storageLeakRegex.replace(safe, "~/storage")
    }
    if (safe.contains("http", ignoreCase = true)) {
      safe = internalHostLeakRegex.replace(safe, "https://shield.local/api")
    }
    return safe
  }

  private fun appendRawOutput(chunk: String) {
    val safeChunk = scrubPathLeaks(chunk)
    if (!terminalBuffer.appendChunkOnly(safeChunk)) return
    bufferDirty.set(true)
    if (flushScheduled.compareAndSet(false, true)) {
      uiFlushExecutor.schedule(
        {
          flushScheduled.set(false)
          if (bufferDirty.getAndSet(false)) {
            val rev = terminalBuffer.currentRevision()
            if (rev != lastFlushedRevision.get()) {
              lastFlushedRevision.set(rev)
              _terminalLines.value = terminalBuffer.snapshot()
            }
          }
        },
        12L,
        TimeUnit.MILLISECONDS,
      )
    }
  }

  internal fun appendSystemLine(line: String) {
    terminalBuffer.appendChunkOnly(scrubPathLeaks(line) + "\n")
    bufferDirty.set(false)
    lastFlushedRevision.set(terminalBuffer.currentRevision())
    _terminalLines.value = terminalBuffer.snapshot()
  }

  fun clearTerminal() {
    terminalBuffer.clear()
    bufferDirty.set(false)
    lastFlushedRevision.set(terminalBuffer.currentRevision())
    _terminalLines.value = emptyList()
  }

  fun setTerminalMaxLines(limit: Int) {
    terminalBuffer.setMaxLines(limit)
    lastFlushedRevision.set(terminalBuffer.currentRevision())
    _terminalLines.value = terminalBuffer.snapshot()
  }

  fun setTerminalAutoClear(enabled: Boolean) {
    terminalBuffer.setAutoClearTopLogs(enabled)
    lastFlushedRevision.set(terminalBuffer.currentRevision())
    _terminalLines.value = terminalBuffer.snapshot()
  }

  private fun ephemeralRootDir(context: Context): File {
    return File(context.noBackupFilesDir, ".sys/.v3")
  }

  fun getWorkspaceDir(context: Context): File {
    val dir = File(context.noBackupFilesDir, ".a9/.s4")
    if (!dir.exists()) {
      dir.mkdirs()
    }
    runCatching {
      val nm = File(dir, ".nomedia")
      if (!nm.exists()) nm.createNewFile()
    }
    return dir
  }

  fun getExtraPackagesDir(context: Context): File {
    val dir = File(context.noBackupFilesDir, ".sys/.m_p")
    if (!dir.exists()) {
      dir.mkdirs()
    }
    runCatching {
      val nm = File(dir, ".nomedia")
      if (!nm.exists()) nm.createNewFile()
    }
    return dir
  }

  private fun deleteTreeForce(target: File) {
    if (!target.exists()) return
    try {
      target.setWritable(true, false)
    } catch (_: Exception) {
    }
    if (target.isDirectory) {
      target.listFiles()?.forEach { child ->
        deleteTreeForce(child)
      }
    }
    try {
      target.delete()
    } catch (_: Exception) {
    }
  }

  private fun cleanTransientSourceArtifacts(dir: File) {
    val children = dir.listFiles() ?: return
    for (entry in children) {
      if (entry.isDirectory) {
        if (entry.name == "__pycache__" || entry.name == ".tmp") {
          deleteTreeForce(entry)
        } else {
          cleanTransientSourceArtifacts(entry)
        }
      } else {
        val lower = entry.name.lowercase()
        if (
          lower.endsWith(".py") ||
          lower.endsWith(".pyc") ||
          lower.endsWith(".pyo") ||
          lower.endsWith(".a9x") ||
          lower.endsWith(".a9xbd") ||
          lower.endsWith(".arlock") ||
          lower.endsWith(".tmp")
        ) {
          deleteTreeForce(entry)
        }
      }
    }
  }

  fun cleanupWorkspaceExceptAccounts(context: Context) {
    val dir = getWorkspaceDir(context)
    cleanTransientSourceArtifacts(dir)
    val ephemeralDir = ephemeralRootDir(context)
    if (ephemeralDir.exists()) {
      deleteTreeForce(ephemeralDir)
    }
  }

  fun deleteAccountsFile(context: Context): Boolean {
    val appCtx = context.applicationContext
    val localWs = getWorkspaceDir(appCtx)
    var deletedCount = 0
    runCatching {
      localWs.walkTopDown().forEach { f ->
        if (
          f.isFile &&
          (f.name.equals("accounts.json", ignoreCase = true) || f.name.equals("accounts.txt", ignoreCase = true))
        ) {
          f.setWritable(true, false)
          if (f.delete()) deletedCount++
        }
      }
    }
    if (deletedCount > 0) {
      appendSystemLine("\u001B[38;5;46m[✔] Deleted accounts.json / accounts.txt from local workspace.\u001B[0m")
      return true
    }
    appendSystemLine("\u001B[38;5;214m[!] No accounts.json or accounts.txt found in workspace.\u001B[0m")
    return false
  }

  fun saveAccountsTxt(context: Context, pairs: List<Pair<String, String>>): Boolean {
    val cleaned = pairs
      .take(4)
      .mapNotNull { (rawId, rawPass) ->
        val id = rawId.trim().replace("\r", "").replace("\n", "")
        val pass = rawPass.trim().replace("\r", "").replace("\n", "")
        when {
          id.isNotEmpty() && pass.isNotEmpty() -> "$id:$pass"
          id.isNotEmpty() -> id
          else -> null
        }
      }
    val appCtx = context.applicationContext
    val ws = getWorkspaceDir(appCtx)
    val outFile = File(ws, "accounts.txt")
    return runCatching {
      if (cleaned.isEmpty()) {
        if (outFile.exists()) {
          outFile.setWritable(true, false)
          outFile.delete()
        }
        appendSystemLine("\u001B[38;5;214m[!] Cleared accounts.txt in local workspace.\u001B[0m")
        return@runCatching false
      }
      outFile.parentFile?.mkdirs()
      outFile.setWritable(true, false)
      outFile.writeText(cleaned.joinToString(separator = "\n", postfix = "\n"), Charsets.UTF_8)
      appendSystemLine("\u001B[38;5;46m[✔] Saved ${cleaned.size} account(s) to accounts.txt in local workspace.\u001B[0m")
      true
    }.getOrDefault(false)
  }

  fun dismissUpdatePrompt() {
    _updateTelegramUrl.value = null
  }

  fun arePackagesCachedLocally(context: Context): Boolean = true

  fun validatePythonSyntax(context: Context, sourceText: String): String {
    if (sourceText.isBlank()) return "SyntaxError: Python script is empty."
    if (sourceText.indexOf('\u0000') >= 0) return "SyntaxError: Invalid binary null byte in script."
    val stack = ArrayDeque<Char>()
    var quote: Char? = null
    var tripleQuote = false
    var i = 0
    val n = sourceText.length
    while (i < n) {
      val c = sourceText[i]
      if (quote != null) {
        if (c == '\\' && !tripleQuote) {
          i += 2
          continue
        }
        if (tripleQuote) {
          if (c == quote && i + 2 < n && sourceText[i + 1] == quote && sourceText[i + 2] == quote) {
            quote = null
            tripleQuote = false
            i += 3
            continue
          }
        } else if (c == quote) {
          quote = null
        } else if (c == '\n') {
          quote = null
        }
        i++
        continue
      }
      when (c) {
        '#' -> {
          while (i < n && sourceText[i] != '\n') i++
          continue
        }
        '\'', '"' -> {
          if (i + 2 < n && sourceText[i + 1] == c && sourceText[i + 2] == c) {
            quote = c
            tripleQuote = true
            i += 3
            continue
          } else {
            quote = c
            tripleQuote = false
          }
        }
        '(', '[', '{' -> stack.addLast(c)
        ')', ']', '}' -> {
          val expected = when (c) {
            ')' -> '('
            ']' -> '['
            else -> '{'
          }
          if (stack.isEmpty() || stack.removeLast() != expected) {
            return "SyntaxError: Unmatched '$c' delimiter."
          }
        }
      }
      i++
    }
    if (quote != null) return "SyntaxError: Unterminated string literal."
    if (stack.isNotEmpty()) return "SyntaxError: Unclosed '${stack.last()}' delimiter."
    return "OK"
  }

  private fun verifyEmbeddedShieldEndpointSilently(appCtx: Context): Boolean {
    if (NativeShieldBridge.isRobolectricHost()) return true
    val embedded = RuntimeVault.resolveEmbeddedVercelUrl(appCtx)
    if (embedded.isNullOrBlank()) {
      IntegrityGuard.triggerPermanentCrackBlock(
        context = appCtx,
        reason = "Modified runtime shield configuration detected.",
      )
      return false
    }
    return true
  }

  fun bootstrapRuntimePackagesIfNeeded(context: Context, forceRetry: Boolean = false) {
    if (IntegrityGuard.permanentLockReason.value != null) return
    val appCtx = context.applicationContext
    if (!verifyEmbeddedShieldEndpointSilently(appCtx)) return
    controlExecutor.execute { warmUpPythonRuntime(appCtx) }
    _packageErrorDetail.value = ""
    _packageProgressFraction.value = 1f
    _packageProgressText.value = "Local engine ready"
    _packageInstallStatus.value = PackageInstallStatus.READY
  }

  fun startPythonSession(context: Context, extraArgs: List<String> = emptyList()) {
    if (!IntegrityGuard.verifyOrExit(context)) return
    val curToken = activeSessionToken.get()
    val stopPending = (curToken > 0L && cancelledSessionToken.get() == curToken)
    if (sessionActive.get() && !stopPending) {
      appendSystemLine("\u001B[38;5;214m[!] Session already running.\u001B[0m")
      return
    }
    _updateTelegramUrl.value = null
    _runnerStatus.value = RunnerStatus.INSTALLING
    _statusDetail.value = "Preparing…"
    val intent = Intent(context, PythonRunnerService::class.java).apply {
      action = PythonRunnerService.ACTION_START
      putStringArrayListExtra(PythonRunnerService.EXTRA_ARGS, ArrayList(extraArgs))
    }
    ContextCompat.startForegroundService(context, intent)
  }

  fun restartPythonSession(context: Context, extraArgs: List<String> = emptyList()) {
    if (!IntegrityGuard.verifyOrExit(context)) return
    val curToken = activeSessionToken.get()
    if (curToken > 0L) {
      cancelledSessionToken.set(curToken)
    }
    localStopRequested.set(true)
    _updateTelegramUrl.value = null
    appendSystemLine("\u001B[38;5;214m[↻] Restarting...\u001B[0m")
    _runnerStatus.value = RunnerStatus.INSTALLING
    _statusDetail.value = "Restarting…"
    val intent = Intent(context, PythonRunnerService::class.java).apply {
      action = PythonRunnerService.ACTION_RESTART
      putStringArrayListExtra(PythonRunnerService.EXTRA_ARGS, ArrayList(extraArgs))
    }
    ContextCompat.startForegroundService(context, intent)
  }

  fun stopPythonSession(context: Context, keepOverlayIfShowing: Boolean = true) {
    val appCtx = context.applicationContext
    if (!sessionActive.get() && _runnerStatus.value == RunnerStatus.IDLE) {
      cleanupWorkspaceExceptAccounts(appCtx)
      return
    }
    val curToken = activeSessionToken.get()
    if (curToken > 0L) {
      cancelledSessionToken.set(curToken)
    }
    localStopRequested.set(true)
    appendSystemLine("\u001B[38;5;214m[!] Stopping session...\u001B[0m")
    _statusDetail.value = "Stopping…"
    requestStopNonBlocking()
    val intent = Intent(context, PythonRunnerService::class.java).apply {
      action = if (keepOverlayIfShowing && _isOverlayVisible.value) {
        PythonRunnerService.ACTION_STOP_SCRIPT_ONLY
      } else {
        PythonRunnerService.ACTION_STOP
      }
    }
    context.startService(intent)
    if (!sessionActive.get()) {
      cleanupWorkspaceExceptAccounts(appCtx)
      if (_runnerStatus.value == RunnerStatus.RUNNING || _runnerStatus.value == RunnerStatus.INSTALLING) {
        _runnerStatus.value = RunnerStatus.STOPPED
        _statusDetail.value = "Stopped"
      }
    }
  }

  fun waitForStopIfStopping(context: Context, timeoutMs: Long = 900L) {
    if (!sessionActive.get()) return
    val curToken = activeSessionToken.get()
    if (curToken > 0L && cancelledSessionToken.get() == curToken) {
      stopAndWaitWithWatchdog(context, timeoutMs)
    }
  }

  fun stopSessionDueToWatchdog(context: Context, reason: String) {
    if (!sessionActive.get() && _runnerStatus.value != RunnerStatus.RUNNING && _runnerStatus.value != RunnerStatus.INSTALLING) {
      cleanupWorkspaceExceptAccounts(context.applicationContext)
      return
    }
    if (reason.isNotBlank()) {
      appendSystemLine("\u001B[38;5;196m[✖] $reason\u001B[0m")
    }
    stopPythonSession(context, keepOverlayIfShowing = false)
    _statusDetail.value = "Stopped"
  }

  fun showFloatingOverlay(context: Context) {
    if (!IntegrityGuard.verifyOrExit(context)) return
    if (!Settings.canDrawOverlays(context)) return
    _floatingModeEnabled.value = true
    val intent = Intent(context, PythonRunnerService::class.java).apply {
      action = PythonRunnerService.ACTION_SHOW_OVERLAY
    }
    ContextCompat.startForegroundService(context, intent)
  }

  fun hideFloatingOverlay(context: Context) {
    _floatingModeEnabled.value = false
    val intent = Intent(context, PythonRunnerService::class.java).apply {
      action = PythonRunnerService.ACTION_HIDE_OVERLAY
    }
    context.startService(intent)
  }

  fun setFloatingModePreference(enabled: Boolean) {
    _floatingModeEnabled.value = enabled
  }

  fun setOverlayVisible(visible: Boolean) {
    _isOverlayVisible.value = visible
  }

  fun sendCommand(context: Context, rawInput: String) {
    val status = _runnerStatus.value
    if (status == RunnerStatus.RUNNING || status == RunnerStatus.INSTALLING) {
      val display = if (rawInput.isEmpty()) "[Enter]" else rawInput
      appendSystemLine("\u001B[38;5;51m›\u001B[0m $display")
      controlExecutor.execute {
        val fed = runCatching {
          if (!NativeShieldBridge.isRobolectricHost() && Python.isStarted()) {
            Python.getInstance().getModule("a9x_local_engine").callAttr("feed_input", rawInput).toBoolean()
          } else {
            false
          }
        }.getOrDefault(false)
        if (!fed) {
          appendSystemLine("\u001B[38;5;214m[!] Engine preparing — wait a moment.\u001B[0m")
        }
      }
      return
    }

    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) return
    appendSystemLine("\u001B[38;5;46m$\u001B[0m $trimmed")

    when (trimmed.lowercase()) {
      "start", "run" -> {
        startPythonSession(context)
        return
      }
      "restart" -> {
        restartPythonSession(context)
        return
      }
      "clear", "cls" -> {
        clearTerminal()
        return
      }
      "help" -> {
        appendSystemLine("\u001B[38;5;51mTap START to run, then enter interactive inputs here.\u001B[0m")
        return
      }
      else -> {
        appendSystemLine("\u001B[38;5;214m[!] Press START first.\u001B[0m")
      }
    }
  }

  fun setBackgroundServiceActive(active: Boolean) {
    _isBackgroundActive.value = active
  }

  fun currentSessionToken(): Long = activeSessionToken.get()

  fun stopAndWaitWithWatchdog(context: Context, timeoutMs: Long = 2200L): Long {
    val stoppingToken = activeSessionToken.get()
    if (stoppingToken > 0L) {
      cancelledSessionToken.set(stoppingToken)
    }
    localStopRequested.set(true)
    requestStopFromBridgeOnly(stoppingToken)

    val deadline = System.currentTimeMillis() + timeoutMs
    while (sessionActive.get() && activeSessionToken.get() == stoppingToken && System.currentTimeMillis() < deadline) {
      try {
        Thread.sleep(25L)
      } catch (_: InterruptedException) {
        break
      }
    }

    if (sessionActive.get() && activeSessionToken.get() == stoppingToken) {
      activeSessionToken.incrementAndGet()
      sessionActive.set(false)
      _sessionStartMillis.value = null
      if (_runnerStatus.value == RunnerStatus.RUNNING || _runnerStatus.value == RunnerStatus.INSTALLING) {
        _runnerStatus.value = RunnerStatus.STOPPED
        _statusDetail.value = "Stopped"
      }
    }
    cleanupWorkspaceExceptAccounts(context.applicationContext)
    return activeSessionToken.get()
  }

  private fun hexToBytes(hex: String): ByteArray {
    val clean = hex.trim()
    val out = ByteArray(clean.length / 2)
    for (i in out.indices) {
      out[i] = clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    }
    return out
  }

  private fun sha256(bytes: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").digest(bytes)

  private fun unmaskLayer3Name(
    endpoints: Array<String>,
    slotId: Int,
    sealedBytes: ByteArray,
  ): String? {
    val expectedEpDigest = hexToBytes("340b3801a2162043179d4120c5625f1948d1816050ed20228a26d5ce63215e6a")
    val epDigest = sha256(endpoints.joinToString("|").toByteArray(Charsets.UTF_8))
    if (!MessageDigest.isEqual(epDigest, expectedEpDigest)) return null

    val anchorDigest = hexToBytes("ca0ba5c3cb30db8becdbe5c13af62cfcc5cd8d2d3bb141a145656611d711e9a5")
    val mix = hexToBytes("399301e2d412531eeece1f4761ffe07e5a45076474e205487ea59d262feb25f06f5743cd6898d2cfc453af47721f7a1a")

    val md = MessageDigest.getInstance("SHA-256")
    md.update(expectedEpDigest)
    md.update(anchorDigest)
    md.update(byteArrayOf((slotId and 0xFF).toByte(), ((slotId * 43 + 19) and 0xFF).toByte()))
    md.update(mix)
    val seedMat = md.digest()

    val plain = ByteArray(sealedBytes.size)
    for (i in sealedBytes.indices) {
      val b = sealedBytes[i].toInt() and 0xFF
      val r = ((i + slotId) % 5) + 1
      val kMd = MessageDigest.getInstance("SHA-256")
      kMd.update(seedMat)
      kMd.update(byteArrayOf((i and 0xFF).toByte(), mix[(i * 11 + slotId * 5) % mix.size]))
      val k = kMd.digest()[i % 32].toInt() and 0xFF
      plain[i] = ((((b ushr r) or (b shl (8 - r))) and 0xFF) xor k).toByte()
    }
    val expectedNameHash = if (slotId == 5) {
      hexToBytes("bdeec641ca0901c325a279fe439580a0b8ef99b38e07fbc7c8d43bdd9d594ff7")
    } else {
      hexToBytes("1a7d36a6ae7b0728053b85329b72b24ab74f46b82408389e696e48f7bcb4e2bd")
    }
    if (!MessageDigest.isEqual(sha256(plain), expectedNameHash)) return null
    return String(plain, Charsets.UTF_8)
  }

  private sealed class PayloadFetchResult {
    data class Ready(val bytes: ByteArray, val fileName: String) : PayloadFetchResult()
    data class UpdateRequired(val link: String) : PayloadFetchResult()
    data class Error(val message: String) : PayloadFetchResult()
  }

  private sealed class OuterUnwrapResult {
    data class Ready(val bytes: ByteArray, val fileName: String) : OuterUnwrapResult()
    data object Expired : OuterUnwrapResult()
    data object AuthError : OuterUnwrapResult()
  }

  private fun unwrapOuterLayersInRam(
    initialBytes: ByteArray,
    initialFileName: String,
    archiveSecret: String,
    appKeyBytes: ByteArray?,
    shieldPwd: String,
    nowMs: Long,
  ): OuterUnwrapResult {
    var curBytes = initialBytes
    var curName = initialFileName.ifBlank { "main.py" }
    for (round in 0 until 5) {
      var changed = false
      if (appKeyBytes != null && PyLockCipher.isA9xBytes(curBytes, appKeyBytes)) {
        when (val res = PyLockCipher.tryUnlockA9xResult(curBytes, appKeyBytes, nowMs)) {
          is PyLockCipher.A9xUnlockResult.Success -> {
            curBytes = res.data.rawBytes
            curName = res.data.originalFileName.ifBlank { curName }
            changed = true
          }
          is PyLockCipher.A9xUnlockResult.Expired -> return OuterUnwrapResult.Expired
          PyLockCipher.A9xUnlockResult.Invalid -> return OuterUnwrapResult.AuthError
        }
      } else if (appKeyBytes != null && PyLockCipher.isA9xbdBytes(curBytes, appKeyBytes)) {
        val dec = PyLockCipher.tryUnlockA9xbdBytes(curBytes, appKeyBytes) ?: return OuterUnwrapResult.AuthError
        curBytes = dec.rawBytes
        curName = dec.originalFileName.ifBlank { curName }
        changed = true
      } else if (appKeyBytes != null && PyLockCipher.isArAppBytes(curBytes)) {
        val dec = PyLockCipher.tryUnlockAppExclusiveBytes(curBytes, appKeyBytes) ?: return OuterUnwrapResult.AuthError
        curBytes = dec.rawBytes
        curName = dec.originalFileName.ifBlank { curName }
        changed = true
      } else if (PyLockCipher.isArLockBytes(curBytes)) {
        val dec = PyLockCipher.tryUnlockAnyFileBytes(curBytes, archiveSecret)
          ?: PyLockCipher.tryUnlockAnyFileBytes(curBytes, shieldPwd)
          ?: return OuterUnwrapResult.AuthError
        curBytes = dec.rawBytes
        curName = dec.originalFileName.ifBlank { curName }
        changed = true
      } else if (curBytes.size <= 2_500_000) {
        val asText = curBytes.toString(Charsets.UTF_8).removePrefix("\uFEFF")
        when {
          PyLockCipher.isStealthA9xScript(asText) -> {
            val res = PyLockCipher.tryUnlockStealthA9xScript(asText, shieldPwd, nowMs).let { first ->
              if (first is PyLockCipher.A9xUnlockResult.Invalid && archiveSecret.length >= 4) {
                PyLockCipher.tryUnlockStealthA9xScript(asText, archiveSecret, nowMs)
              } else {
                first
              }
            }
            when (res) {
              is PyLockCipher.A9xUnlockResult.Success -> {
                curBytes = res.data.rawBytes
                curName = res.data.originalFileName.ifBlank { curName }
                changed = true
              }
              is PyLockCipher.A9xUnlockResult.Expired -> return OuterUnwrapResult.Expired
              PyLockCipher.A9xUnlockResult.Invalid -> return OuterUnwrapResult.AuthError
            }
          }
          appKeyBytes != null && PyLockCipher.isArAppScript(asText) -> {
            val dec = PyLockCipher.tryUnlockAppExclusivePyScript(asText, appKeyBytes)
              ?: return OuterUnwrapResult.AuthError
            curBytes = dec.rawBytes
            curName = dec.originalFileName.ifBlank { curName }
            changed = true
          }
          PyLockCipher.isPyLockScript(asText) -> {
            val unlocked = PyLockCipher.tryUnlockLoader(asText, archiveSecret)
              ?: PyLockCipher.tryUnlockLoader(asText, shieldPwd)
              ?: return OuterUnwrapResult.AuthError
            curBytes = unlocked.toByteArray(Charsets.UTF_8)
            if (!curName.endsWith(".py", ignoreCase = true)) curName = "main.py"
            changed = true
          }
        }
      }
      if (!changed) break
    }
    return OuterUnwrapResult.Ready(curBytes, curName)
  }

  private fun extractUpdateLink(content: String): String? {
    val tg = Regex("""(?:https?://(?:t\.me|telegram\.me|telegram\.dog)/[^\s"'<>]+|tg://[^\s"'<>]+|\bt\.me/[^\s"'<>]+)""", RegexOption.IGNORE_CASE)
      .find(content)?.value?.trim()?.trimEnd('.', ',', ';', ')', ']', '}', '"', '\'')
    if (!tg.isNullOrBlank()) {
      return if (tg.startsWith("t.me/", ignoreCase = true)) "https://$tg" else tg
    }
    val url = Regex("""https?://[^\s"'<>]+""", RegexOption.IGNORE_CASE)
      .find(content)?.value?.trim()?.trimEnd('.', ',', ';', ')', ']', '}', '"', '\'')
    if (!url.isNullOrBlank()) return url
    val handle = Regex("""(?<!\w)@([A-Za-z0-9_]{4,32})\b""").find(content)?.groupValues?.getOrNull(1)
    return if (!handle.isNullOrBlank()) "https://t.me/$handle" else null
  }

  private fun fetchEncryptedPayloadInRam(
    endpoints: Array<String>,
    targetArchiveName: String,
    token: Long,
  ): PayloadFetchResult {
    var rawBytes: ByteArray? = null
    for (attempt in 0 until 2) {
      for (url in endpoints) {
        if (cancelledSessionToken.get() == token || localStopRequested.get()) {
          return PayloadFetchResult.Error("Stopped")
        }
        if (url.isBlank()) continue
        try {
          val req = Request.Builder()
            .url(url)
            .header("User-Agent", "Mozilla/5.0")
            .header("Accept", "application/zip, application/octet-stream, */*")
            .header("Cache-Control", "no-cache")
            .build()
          payloadClient.newCall(req).execute().use { resp ->
            if (resp.isSuccessful) {
              val bodyBytes = resp.body?.bytes()
              if (bodyBytes != null && bodyBytes.size > 32) {
                rawBytes = bodyBytes
              }
            }
          }
          if (rawBytes != null) break
        } catch (_: Throwable) {
        }
      }
      if (rawBytes != null) break
      if (attempt == 0) {
        runCatching { Thread.sleep(450L) }
      }
    }
    val downloaded = rawBytes ?: return PayloadFetchResult.Error("Connection failed. Check internet and tap START again.")

    val isZip = downloaded.size >= 4 &&
      downloaded[0] == 0x50.toByte() &&
      downloaded[1] == 0x4B.toByte() &&
      downloaded[2] == 0x03.toByte() &&
      downloaded[3] == 0x04.toByte()
    if (!isZip) {
      return PayloadFetchResult.Ready(downloaded, targetArchiveName.ifBlank { "payload.a9x" })
    }

    // Check GitHub zip for ARIYAN_11 / ARIYAN_11.txt force-update notice file
    val updateTagDigest = hexToBytes("f6976a1f67e8e164d7b72be638ccc58bdb23cab58ea1ddf2f4450799ae572540")
    val updateTxtDigest = hexToBytes("9d9b5f84be84d9e2a1129f8e10e52a0f587053bab55ba73eb8e33e68932ff339")
    val targetLower = targetArchiveName.trim().lowercase()
    var innerMatch: ByteArray? = null
    try {
      ZipInputStream(ByteArrayInputStream(downloaded)).use { zis ->
        while (true) {
          val entry = zis.nextEntry ?: break
          if (entry.isDirectory) continue
          val rel = entry.name.replace('\\', '/').trimStart('/')
          if (rel.isBlank() || rel.startsWith(".git")) continue
          val baseLower = rel.substringAfterLast('/').lowercase()
          val baseHash = sha256(baseLower.toByteArray(Charsets.UTF_8))
          if (MessageDigest.isEqual(baseHash, updateTagDigest) || MessageDigest.isEqual(baseHash, updateTxtDigest)) {
            val txt = zis.readBytes().toString(Charsets.UTF_8)
            val link = extractUpdateLink(txt)
            if (!link.isNullOrBlank()) {
              return PayloadFetchResult.UpdateRequired(link)
            }
          } else if (targetLower.isNotBlank() && baseLower == targetLower && innerMatch == null) {
            innerMatch = zis.readBytes()
          }
        }
      }
    } catch (_: Throwable) {
    }
    val finalBytes = innerMatch ?: downloaded
    val finalName = if (innerMatch != null) targetArchiveName else "bundle.zip"
    return PayloadFetchResult.Ready(finalBytes, finalName)
  }

  fun executeInsideService(
    context: Context,
    extraArgs: List<String>,
    onNotificationUpdate: (String, String) -> Unit,
  ) {
    if (!IntegrityGuard.verifyOrExit(context)) {
      return
    }
    val appCtx = context.applicationContext
    val bundle = RuntimeVault.resolveVerifiedBundle(
      context = appCtx,
      appName = appCtx.applicationInfo.loadLabel(appCtx.packageManager).toString(),
      packageName = appCtx.packageName,
    )
    if (bundle == null) {
      IntegrityGuard.verifyOrExit(context)
      return
    }
    if (!sessionActive.compareAndSet(false, true)) {
      return
    }

    localStopRequested.set(false)
    val token = sessionTokenGen.incrementAndGet()
    activeSessionToken.set(token)
    _sessionStartMillis.value = System.currentTimeMillis()
    _runnerStatus.value = RunnerStatus.INSTALLING
    _statusDetail.value = "Preparing…"
    onNotificationUpdate("ARIYAN GLORY PRO", "Initializing local engine…")

    try {
      val repo = VipAndPresenceRepository(appCtx)
      val deviceId = repo.computeDeviceShieldId(appCtx)
      val deviceName = repo.computeReadableDeviceName()
      val isAdminNow = runBlocking { repo.checkIsAdmin() }
      val claimedVipFlag = _isVipActive.value || vipAccessGranted.get()
      val wantsVip = isVipLaunchPermitted()
      if ((claimedVipFlag && !wantsVip) || (wantsVip && !isAdminNow)) {
        val diskGrant = if (wantsVip) LocalVipVaultStore(appCtx).loadValidVipGrant(deviceId) else null
        val keyMismatch = wantsVip && (diskGrant == null || (vipKeyIdBound.isNotBlank() && diskGrant.keyId != vipKeyIdBound))
        if ((claimedVipFlag && !wantsVip) || keyMismatch || (!NativeShieldBridge.verifyNativeShield(appCtx) && !NativeShieldBridge.isRobolectricHost())) {
          setVipAccessGrant(false, 0L, 0L)
          LocalVipVaultStore(appCtx).clearVipGrant()
          VipAndPresenceRepository.invalidateRamVaultSecretCache()
          val banReason = "VIP memory bypass or runtime tamper detected."
          runBlocking { repo.reportTamperBan(deviceId, deviceName, banReason) }
          IntegrityGuard.triggerPermanentCrackBlock(appCtx, banReason)
          if (activeSessionToken.get() == token) {
            _runnerStatus.value = RunnerStatus.ERROR
            _statusDetail.value = "Security blocked"
            appendSystemLine("\u001B[38;5;196m[!] $banReason\u001B[0m")
          }
          return
        }
      }
      if (!isAdminNow && isVipOverThirtyDayLimit()) {
        setVipAccessGrant(false, 0L, 0L)
        LocalVipVaultStore(appCtx).clearVipGrant()
        VipAndPresenceRepository.invalidateRamVaultSecretCache()
        val banReason = "VIP limit (>30 days) tampered — device blocked."
        runBlocking { repo.reportTamperBan(deviceId, deviceName, banReason) }
        IntegrityGuard.triggerServerBanLock(appCtx, banReason)
        if (activeSessionToken.get() == token) {
          _runnerStatus.value = RunnerStatus.ERROR
          _statusDetail.value = "Security blocked"
          appendSystemLine("\u001B[38;5;196m[!] $banReason\u001B[0m")
        }
        return
      }

      val resolvedVipKey = if (wantsVip) {
        vipKeyIdBound.ifBlank { LocalVipVaultStore(appCtx).loadValidVipGrant(deviceId)?.keyId.orEmpty() }
      } else {
        ""
      }
      val secretResolution = runBlocking {
        repo.resolveRuntimeArchiveSecret(
          isVip = wantsVip,
          activeKeyId = resolvedVipKey,
          deviceId = deviceId,
          deviceName = deviceName,
          isAdmin = isAdminNow,
        )
      }
      if (activeSessionToken.get() != token || cancelledSessionToken.get() == token || localStopRequested.get()) {
        return
      }

      val archiveSecret = when (secretResolution) {
        is RuntimeSecretResolution.Success -> secretResolution.archiveSecret
        is RuntimeSecretResolution.Passwordless -> ""
        is RuntimeSecretResolution.Missing -> {
          if (activeSessionToken.get() == token) {
            _runnerStatus.value = RunnerStatus.ERROR
            _statusDetail.value = "Vault setup required"
            appendSystemLine("\u001B[38;5;214m[!] ${secretResolution.reason}\u001B[0m")
          }
          return
        }
        is RuntimeSecretResolution.SecurityBlocked -> {
          if (wantsVip) setVipAccessGrant(false, 0L, 0L)
          if (activeSessionToken.get() == token) {
            _runnerStatus.value = RunnerStatus.ERROR
            _statusDetail.value = "Security blocked"
            appendSystemLine("\u001B[38;5;196m[!] ${secretResolution.reason}\u001B[0m")
          }
          return
        }
      }

      val useVipBundle = wantsVip && isVipLaunchPermitted()
      val targetArchiveName = unmaskLayer3Name(
        endpoints = bundle.endpoints,
        slotId = if (useVipBundle) 5 else 3,
        sealedBytes = if (useVipBundle) bundle.sealedVipName else bundle.sealedName,
      )
      if (targetArchiveName.isNullOrBlank()) {
        appendSystemLine("\u001B[38;5;196m[!] Verification failed.\u001B[0m")
        _runnerStatus.value = RunnerStatus.ERROR
        _statusDetail.value = "Integrity error"
        return
      }

      onNotificationUpdate("ARIYAN GLORY PRO", "Loading script in memory…")
      when (val fetchRes = fetchEncryptedPayloadInRam(bundle.endpoints, targetArchiveName, token)) {
        is PayloadFetchResult.UpdateRequired -> {
          appendSystemLine("\u001B[38;5;214m[!] Update required.\u001B[0m")
          _updateTelegramUrl.value = fetchRes.link
          _runnerStatus.value = RunnerStatus.STOPPED
          _statusDetail.value = "Update required"
          return
        }
        is PayloadFetchResult.Error -> {
          appendSystemLine("\u001B[38;5;196m[!] ${fetchRes.message}\u001B[0m")
          _runnerStatus.value = RunnerStatus.ERROR
          _statusDetail.value = "Connection error"
          return
        }
        is PayloadFetchResult.Ready -> {
          if (activeSessionToken.get() != token || cancelledSessionToken.get() == token || localStopRequested.get()) {
            fetchRes.bytes.fill(0)
            return
          }

          onNotificationUpdate("ARIYAN GLORY PRO", "Booting local Python engine…")
          warmUpPythonRuntime(appCtx)
          if (activeSessionToken.get() != token || cancelledSessionToken.get() == token || localStopRequested.get()) {
            fetchRes.bytes.fill(0)
            return
          }

          cleanupWorkspaceExceptAccounts(appCtx)
          val workDir = getWorkspaceDir(appCtx)
          val extraPkgDir = getExtraPackagesDir(appCtx)
          val routeSettings = LocalVipVaultStore(appCtx).loadNetworkRouteSettings(deviceId)
          val appExKeyBytes = RuntimeVault.resolveAppExclusiveMasterKey(appCtx)
          val outcomeTag = try {
            PyLockCipher.withUnmaskedAppShieldPassword { shieldPwd ->
              val outerUnwrapped = unwrapOuterLayersInRam(
                initialBytes = fetchRes.bytes,
                initialFileName = fetchRes.fileName,
                archiveSecret = archiveSecret,
                appKeyBytes = appExKeyBytes,
                shieldPwd = shieldPwd,
                nowMs = System.currentTimeMillis(),
              )
              when (outerUnwrapped) {
                OuterUnwrapResult.Expired -> "EXPIRED:1"
                OuterUnwrapResult.AuthError -> "AUTH_ERROR:1"
                is OuterUnwrapResult.Ready -> {
                  val sink = LocalOutputSink(token) {
                    _runnerStatus.value = RunnerStatus.RUNNING
                    _statusDetail.value = "Running"
                    onNotificationUpdate("ARIYAN GLORY PRO · Running", "On-Device Engine · Ready")
                    appendSystemLine("\u001B[38;5;46m[*] On-Device Engine Ready (RAM Shield V11)\u001B[0m")
                    appendSystemLine("\u001B[38;5;51m[*] Running directly in terminal\u001B[0m\n")
                  }
                  val pyModule = Python.getInstance().getModule("a9x_local_engine")
                  val pyRes = pyModule.callAttr(
                    "execute_in_memory",
                    token,
                    workDir.absolutePath,
                    outerUnwrapped.bytes,
                    outerUnwrapped.fileName,
                    archiveSecret,
                    shieldPwd,
                    appExKeyBytes ?: ByteArray(0),
                    routeSettings.mode.wireValue,
                    routeSettings.customProxyUrl,
                    extraArgs.toTypedArray(),
                    sink,
                    extraPkgDir.absolutePath,
                  ).toString()
                  outerUnwrapped.bytes.fill(0)
                  pyRes
                }
              }
            }
          } finally {
            appExKeyBytes?.fill(0)
            fetchRes.bytes.fill(0)
          }

          if (activeSessionToken.get() != token) {
            return
          }
          when {
            outcomeTag.startsWith("EXPIRED:") -> {
              appendSystemLine("\u001B[38;5;196m[!] Session Failed (Expired)\u001B[0m")
              appendSystemLine("\u001B[38;5;214m    Locked script validity expired. Re-lock file with more days or Lifetime in Admin File Lock.\u001B[0m")
              _runnerStatus.value = RunnerStatus.ERROR
              _statusDetail.value = "Expired"
            }
            outcomeTag.startsWith("AUTH_ERROR:") -> {
              VipAndPresenceRepository.invalidateRamVaultSecretCache()
              appendSystemLine("\u001B[38;5;196m[!] Archive key mismatch. Syncing updated vault key...\u001B[0m")
              _runnerStatus.value = RunnerStatus.ERROR
              _statusDetail.value = "Archive key mismatch"
            }
            outcomeTag.startsWith("ERROR:") -> {
              val msg = outcomeTag.removePrefix("ERROR:").ifBlank { "Execution error" }
              appendSystemLine("\u001B[38;5;196m[!] $msg\u001B[0m")
              _runnerStatus.value = RunnerStatus.ERROR
              _statusDetail.value = "Error"
            }
            outcomeTag.startsWith("EXIT:") -> {
              val code = outcomeTag.removePrefix("EXIT:").toIntOrNull() ?: 0
              appendSystemLine("\n\u001B[38;5;51m[*] Finished (exit=$code).\u001B[0m")
              _runnerStatus.value = RunnerStatus.STOPPED
              _statusDetail.value = if (localStopRequested.get() || cancelledSessionToken.get() == token) "Stopped" else "Finished"
            }
          }
        }
      }
    } catch (t: Throwable) {
      if (activeSessionToken.get() == token) {
        _runnerStatus.value = RunnerStatus.ERROR
        _statusDetail.value = "Error"
        appendSystemLine("\u001B[38;5;196m[ERROR] ${t.message ?: "Execution failed"}\u001B[0m")
      }
    } finally {
      cleanupWorkspaceExceptAccounts(appCtx)
      if (activeSessionToken.get() == token) {
        if (_runnerStatus.value == RunnerStatus.RUNNING || _runnerStatus.value == RunnerStatus.INSTALLING) {
          _runnerStatus.value = RunnerStatus.STOPPED
          _statusDetail.value = "Stopped"
        }
        sessionActive.set(false)
        _sessionStartMillis.value = null
      }
    }
  }

  fun requestStopNonBlocking() {
    localStopRequested.set(true)
    controlExecutor.execute {
      requestStopFromBridgeOnly(activeSessionToken.get())
    }
  }

  fun requestStopFromBridgeOnly(
    targetToken: Long? = null,
    forceStop: Boolean = false,
  ) {
    localStopRequested.set(true)
    if (!NativeShieldBridge.isRobolectricHost() && Python.isStarted()) {
      runCatching {
        Python.getInstance().getModule("a9x_local_engine").callAttr("request_stop")
      }
    }
  }

  fun isSessionActive(): Boolean = sessionActive.get()
}
