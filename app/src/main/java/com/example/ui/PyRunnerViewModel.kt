package com.example.ui

import android.Manifest
import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.SystemClock
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.BuildConfig
import com.example.R
import com.example.firebase.AdminLockoutRecord
import com.example.firebase.AdminLockoutStatus
import com.example.firebase.AdminOnlineLoginOutcome
import com.example.firebase.AdminSessionExpiredException
import com.example.firebase.AdminVaultSecretsStatus
import com.example.firebase.AppUserRecord
import com.example.firebase.BlockedDeviceRecord
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.LocalVipVaultStore
import com.example.firebase.PostStartWatchdogResult
import com.example.firebase.TamperAlertRecord
import com.example.firebase.VercelAdminSecrets
import com.example.firebase.VipAccessState
import com.example.firebase.VipActivationFailure
import com.example.firebase.VipAndPresenceRepository
import com.example.firebase.VipFreePostRecord
import com.example.firebase.VipKeyRecord
import com.example.firebase.formatKeyDurationHours
import com.example.network.NetworkRouteMode
import com.example.network.NetworkRouteSettings
import com.example.network.VercelApiClient
import com.example.python.IntegrityGuard
import com.example.python.PackageInstallStatus
import com.example.python.PyLockCipher
import com.example.python.PythonRuntimeManager
import com.example.python.RunnerStatus
import com.example.python.TerminalLine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

enum class PyLockPasswordMode {
  STEALTH_PY_A9X,
  APP_EXCLUSIVE,
  APP_OPAQUE_A9XBD,
  CUSTOM,
}

data class PyLockToolState(
  val sourceFileName: String = "",
  val sourceContent: String = "",
  val sourceRawBytes: ByteArray = ByteArray(0),
  val sourceBytes: Int = 0,
  val isPythonFile: Boolean = false,
  val isAlreadyLockedFile: Boolean = false,
  val detectedLockFormat: String = "",
  val syntaxValid: Boolean = false,
  val syntaxMessage: String = "",
  val encryptedCode: String = "",
  val outputBytes: ByteArray = ByteArray(0),
  val isBinaryOutput: Boolean = false,
  val outputMimeType: String = "application/octet-stream",
  val outputFileName: String = "",
  val isProcessing: Boolean = false,
  val error: String? = null,
  val success: String? = null,
) {
  val hasOutput: Boolean
    get() = outputBytes.isNotEmpty() || encryptedCode.isNotEmpty()
}

data class PyRunnerUiState(
  val runnerStatus: RunnerStatus = RunnerStatus.IDLE,
  val statusDetail: String = "Ready",
  val terminalLines: List<TerminalLine> = emptyList(),
  val isBackgroundActive: Boolean = false,
  val isOverlayVisible: Boolean = false,
  val floatingModeEnabled: Boolean = true,
  val hasOverlayPermission: Boolean = false,
  val elapsedSeconds: Long = 0L,
  val commandInput: String = "",
  val updateTelegramUrl: String? = null,
  val packageInstallStatus: PackageInstallStatus = PackageInstallStatus.IDLE,
  val packageProgressText: String = "",
  val packageProgressFraction: Float = 0f,
  val packageErrorDetail: String = "",
  val vipState: VipAccessState = VipAccessState(),
  val vipErrorMessage: String? = null,
  val isVipSyncing: Boolean = false,
  val vipUnlockCelebrationKey: String? = null,
  val vipUnlockCelebrationDuration: String = "",
  val vipFreePost: VipFreePostRecord = VipFreePostRecord(),
  val adminKeys: List<VipKeyRecord> = emptyList(),
  val adminBlockedDevices: List<BlockedDeviceRecord> = emptyList(),
  val adminLockouts: List<AdminLockoutRecord> = emptyList(),
  val adminUsers: List<AppUserRecord> = emptyList(),
  val usersLastSyncedMs: Long = 0L,
  val adminLockoutStatus: AdminLockoutStatus = AdminLockoutStatus(),
  val isAdminSyncing: Boolean = false,
  val adminNotice: String? = null,
  val globalConfig: GlobalAppConfigRecord = GlobalAppConfigRecord(),
  val isAdminAuthInProgress: Boolean = false,
  val showAdminLoginDialog: Boolean = false,
  val showAdminDialog: Boolean = false,
  val showAuthCancelledDialog: Boolean = false,
  val authCancelledDiagnostic: String? = null,
  val nonAdminDeniedEmail: String? = null,
  val adminAuthError: String? = null,
  val adminOnlineLoginError: String? = null,
  val isAdminPasswordChanging: Boolean = false,
  val adminPasswordChangeError: String? = null,
  val adminPasswordChangeSuccess: String? = null,
  val vaultSecretsStatus: AdminVaultSecretsStatus = AdminVaultSecretsStatus(),
  val isVaultSecretsSaving: Boolean = false,
  val vaultSecretsError: String? = null,
  val vaultSecretsSuccess: String? = null,
  val currentSigningCertSha256: String = "",
  val permanentLockReason: String? = null,
  val pyLockToolState: PyLockToolState = PyLockToolState(),
  val adminTamperAlerts: List<TamperAlertRecord> = emptyList(),
  val vercelAdminSecrets: VercelAdminSecrets = VercelAdminSecrets(),
  val vercelVerifyInProgress: Boolean = false,
  val vercelVerifyMessage: String? = null,
  val vercelVerifyOk: Boolean? = null,
  val isTopNotificationDismissed: Boolean = false,
  val isGatewayConnected: Boolean = false,
  val networkRouteSettings: NetworkRouteSettings = NetworkRouteSettings(mode = NetworkRouteMode.DIRECT_ASIA),
) {
  val isRunningOrInstalling: Boolean
    get() = runnerStatus == RunnerStatus.RUNNING || runnerStatus == RunnerStatus.INSTALLING
  val unreadTamperAlertCount: Int
    get() = adminTamperAlerts.count { !it.read }
}

private data class DeviceStartupSnapshot(
  val integrityOk: Boolean,
  val localVip: VipAccessState,
)

class PyRunnerViewModel(
  private val app: Application,
  private val repo: VipAndPresenceRepository,
) : ViewModel() {

  private val deviceShieldId: String = repo.computeDeviceShieldId(app)
  private val deviceName: String = repo.computeReadableDeviceName()
  private val currentSigningCertSha256: String = IntegrityGuard.getSigningCertSha256(app)

  private val commandInputFlow = MutableStateFlow("")
  private val elapsedSecondsFlow = MutableStateFlow(0L)
  private val overlayPermissionFlow = MutableStateFlow(Settings.canDrawOverlays(app))
  private val vipStateFlow = MutableStateFlow(
    VipAccessState(
      deviceShieldId = deviceShieldId,
      deviceName = deviceName,
    ),
  )
  private val vipErrorFlow = MutableStateFlow<String?>(null)
  private val isVipSyncingFlow = MutableStateFlow(false)
  private val vipUnlockCelebrationKeyFlow = MutableStateFlow<String?>(null)
  private val vipUnlockCelebrationDurationFlow = MutableStateFlow("")
  private val vipFreePostFlow = MutableStateFlow(repo.loadCachedVipFreePost())
  private val adminKeysFlow = MutableStateFlow<List<VipKeyRecord>>(emptyList())
  private val adminBlockedDevicesFlow = MutableStateFlow<List<BlockedDeviceRecord>>(emptyList())
  private val adminLockoutsFlow = MutableStateFlow<List<AdminLockoutRecord>>(emptyList())
  private val adminUsersFlow = MutableStateFlow(repo.loadCachedAdminUsers())
  private val usersLastSyncedMsFlow = MutableStateFlow(repo.getAdminUsersCachedAtMs())
  private val adminLockoutStatusFlow = MutableStateFlow(repo.getLocalAdminLockoutStatus())
  private val isAdminSyncingFlow = MutableStateFlow(false)
  private val adminNoticeFlow = MutableStateFlow<String?>(null)
  private val globalConfigFlow = MutableStateFlow(repo.loadCachedGlobalConfig())
  private val dismissedServerUpdateUrlFlow = MutableStateFlow<String?>(null)
  private val dismissedTopNotifSignatureFlow = MutableStateFlow(repo.loadDismissedNotifSignature())
  private val isGatewayConnectedFlow = MutableStateFlow(false)
  @Volatile private var lastForegroundSyncMs: Long = 0L
  private var postStartWatchdogJob: Job? = null
  private var gatewayVerifyJob: Job? = null

  private val isAdminAuthInProgressFlow = MutableStateFlow(false)
  private val showAdminLoginDialogFlow = MutableStateFlow(false)
  private val showAdminDialogFlow = MutableStateFlow(false)
  private val showAuthCancelledDialogFlow = MutableStateFlow(false)
  private val authCancelledDiagnosticFlow = MutableStateFlow<String?>(null)
  private val nonAdminDeniedEmailFlow = MutableStateFlow<String?>(null)
  private val adminAuthErrorFlow = MutableStateFlow<String?>(null)
  private val adminOnlineLoginErrorFlow = MutableStateFlow<String?>(null)
  private val isAdminPasswordChangingFlow = MutableStateFlow(false)
  private val adminPasswordChangeErrorFlow = MutableStateFlow<String?>(null)
  private val adminPasswordChangeSuccessFlow = MutableStateFlow<String?>(null)
  private val vaultSecretsStatusFlow = MutableStateFlow(AdminVaultSecretsStatus())
  private val isVaultSecretsSavingFlow = MutableStateFlow(false)
  private val vaultSecretsErrorFlow = MutableStateFlow<String?>(null)
  private val vaultSecretsSuccessFlow = MutableStateFlow<String?>(null)
  private val pyLockToolFlow = MutableStateFlow(PyLockToolState())
  private val adminTamperAlertsFlow = MutableStateFlow<List<TamperAlertRecord>>(emptyList())
  private val vercelAdminSecretsFlow = MutableStateFlow(VercelAdminSecrets())
  private val vercelVerifyInProgressFlow = MutableStateFlow(false)
  private val vercelVerifyMessageFlow = MutableStateFlow<String?>(null)
  private val vercelVerifyOkFlow = MutableStateFlow<Boolean?>(null)
  private val notifiedTamperAlertIds = HashSet<String>()

  private val baseRunnerFlow = combine(
    PythonRuntimeManager.runnerStatus,
    PythonRuntimeManager.statusDetail,
    PythonRuntimeManager.terminalLines,
    PythonRuntimeManager.isBackgroundActive,
    PythonRuntimeManager.isOverlayVisible,
  ) { status, detail, lines, bgActive, overlayVis ->
    BaseRunnerSnapshot(
      runnerStatus = status,
      statusDetail = detail,
      terminalLines = lines,
      isBackgroundActive = bgActive,
      isOverlayVisible = overlayVis,
    )
  }

  private val packageBootstrapFlow = combine(
    PythonRuntimeManager.packageInstallStatus,
    PythonRuntimeManager.packageProgressText,
    PythonRuntimeManager.packageProgressFraction,
    PythonRuntimeManager.packageErrorDetail,
  ) { status, text, fraction, errDetail ->
    PackageBootstrapSnapshot(
      status = status,
      progressText = text,
      progressFraction = fraction,
      errorDetail = errDetail,
    )
  }

  private val vipPortalUiFlow = combine(
    vipStateFlow,
    vipErrorFlow,
    isVipSyncingFlow,
    vipUnlockCelebrationKeyFlow,
    vipUnlockCelebrationDurationFlow,
  ) { vipState, vipError, isSyncing, celKey, celDuration ->
    VipPortalUiSnapshot(
      vipState = vipState,
      vipErrorMessage = vipError,
      isVipSyncing = isSyncing,
      celebrationKey = celKey,
      celebrationDuration = celDuration,
    )
  }

  private val adminConfigSnapshotFlow = combine(
    globalConfigFlow,
    vipFreePostFlow,
    adminBlockedDevicesFlow,
    adminLockoutsFlow,
    isAdminPasswordChangingFlow,
    adminPasswordChangeErrorFlow,
    adminPasswordChangeSuccessFlow,
    isAdminSyncingFlow,
  ) { values ->
    @Suppress("UNCHECKED_CAST")
    AdminConfigSnapshot(
      globalConfig = values[0] as GlobalAppConfigRecord,
      vipFreePost = values[1] as VipFreePostRecord,
      adminBlockedDevices = values[2] as List<BlockedDeviceRecord>,
      adminLockouts = values[3] as List<AdminLockoutRecord>,
      isAdminPasswordChanging = values[4] as Boolean,
      adminPasswordChangeError = values[5] as String?,
      adminPasswordChangeSuccess = values[6] as String?,
      isAdminSyncing = values[7] as Boolean,
    )
  }

  private val adminUsersDirSnapshotFlow = combine(
    adminUsersFlow,
    usersLastSyncedMsFlow,
  ) { users, cachedAt ->
    users to cachedAt
  }

  private val authUiFlow = combine<Any?, AdminAuthUiSnapshot>(
    isAdminAuthInProgressFlow,
    showAdminLoginDialogFlow,
    showAdminDialogFlow,
    showAuthCancelledDialogFlow,
    authCancelledDiagnosticFlow,
    nonAdminDeniedEmailFlow,
    adminAuthErrorFlow,
    adminOnlineLoginErrorFlow,
    adminLockoutStatusFlow,
  ) { values ->
    AdminAuthUiSnapshot(
      isAdminAuthInProgress = values[0] as Boolean,
      showAdminLoginDialog = values[1] as Boolean,
      showAdminDialog = values[2] as Boolean,
      showAuthCancelledDialog = values[3] as Boolean,
      authCancelledDiagnostic = values[4] as String?,
      nonAdminDeniedEmail = values[5] as String?,
      adminAuthError = values[6] as String?,
      adminOnlineLoginError = values[7] as String?,
      adminLockoutStatus = values[8] as AdminLockoutStatus,
    )
  }

  private val vaultSecretsUiFlow = combine(
    vaultSecretsStatusFlow,
    isVaultSecretsSavingFlow,
    vaultSecretsErrorFlow,
    vaultSecretsSuccessFlow,
  ) { status, isSaving, err, success ->
    VaultSecretsUiSnapshot(
      status = status,
      isSaving = isSaving,
      error = err,
      success = success,
    )
  }

  private val vercelUiFlow = combine(
    adminTamperAlertsFlow,
    vercelAdminSecretsFlow,
    vercelVerifyInProgressFlow,
    vercelVerifyMessageFlow,
    vercelVerifyOkFlow,
  ) { alerts, secrets, verifying, msg, ok ->
    VercelAdminUiSnapshot(
      tamperAlerts = alerts,
      secrets = secrets,
      verifyInProgress = verifying,
      verifyMessage = msg,
      verifyOk = ok,
    )
  }

  private val panelMetaFlow = combine(
    vipPortalUiFlow,
    adminKeysFlow,
    adminNoticeFlow,
    adminConfigSnapshotFlow,
    authUiFlow,
    adminUsersDirSnapshotFlow,
    vaultSecretsUiFlow,
    vercelUiFlow,
  ) { values ->
    @Suppress("UNCHECKED_CAST")
    val usersPair = values[5] as Pair<List<AppUserRecord>, Long>
    PanelMetaSnapshot(
      vipPortal = values[0] as VipPortalUiSnapshot,
      adminKeys = values[1] as List<VipKeyRecord>,
      adminNotice = values[2] as String?,
      configSnapshot = values[3] as AdminConfigSnapshot,
      authUi = values[4] as AdminAuthUiSnapshot,
      adminUsers = usersPair.first,
      usersLastSyncedMs = usersPair.second,
      vaultUi = values[6] as VaultSecretsUiSnapshot,
      vercelUi = values[7] as VercelAdminUiSnapshot,
    )
  }

  val uiState: StateFlow<PyRunnerUiState> =
    combine(
      baseRunnerFlow,
      packageBootstrapFlow,
      PythonRuntimeManager.floatingModeEnabled,
      overlayPermissionFlow,
      elapsedSecondsFlow,
      commandInputFlow,
      PythonRuntimeManager.updateTelegramUrl,
      panelMetaFlow,
      dismissedServerUpdateUrlFlow,
      IntegrityGuard.permanentLockReason,
      pyLockToolFlow,
      dismissedTopNotifSignatureFlow,
      isGatewayConnectedFlow,
    ) { values ->
      val base = values[0] as BaseRunnerSnapshot
      val pkg = values[1] as PackageBootstrapSnapshot
      val floatEnabled = values[2] as Boolean
      val hasPerm = values[3] as Boolean
      val elapsed = values[4] as Long
      val input = values[5] as String
      val localUpdateUrl = values[6] as String?
      val meta = values[7] as PanelMetaSnapshot
      val dismissedServerUrl = values[8] as String?
      val permLockReason = values[9] as String?
      val pyLockState = values[10] as PyLockToolState
      val dismissedNotifSig = values[11] as String?
      val gatewayConnected = values[12] as Boolean
      val cfg = meta.configSnapshot.globalConfig
      val curNotifSig = "${cfg.notifTitle}|${cfg.notifMessage}|${cfg.notifAccent}"
      val serverUpdateUrl = cfg.forceUpdateUrl
        .takeIf {
          it.isNotBlank() &&
            !meta.vipPortal.vipState.isAdmin &&
            (!cfg.allowDismissUpdate || it != dismissedServerUrl)
        }
      val effectiveUpdateUrl = localUpdateUrl?.takeIf { it.isNotBlank() } ?: serverUpdateUrl
      PyRunnerUiState(
        runnerStatus = base.runnerStatus,
        statusDetail = base.statusDetail,
        terminalLines = base.terminalLines,
        isBackgroundActive = base.isBackgroundActive,
        isOverlayVisible = base.isOverlayVisible,
        floatingModeEnabled = floatEnabled,
        hasOverlayPermission = hasPerm,
        elapsedSeconds = elapsed,
        commandInput = input,
        updateTelegramUrl = effectiveUpdateUrl,
        packageInstallStatus = pkg.status,
        packageProgressText = pkg.progressText,
        packageProgressFraction = pkg.progressFraction,
        packageErrorDetail = pkg.errorDetail,
        vipState = meta.vipPortal.vipState,
        vipErrorMessage = meta.vipPortal.vipErrorMessage,
        isVipSyncing = meta.vipPortal.isVipSyncing,
        vipUnlockCelebrationKey = meta.vipPortal.celebrationKey,
        vipUnlockCelebrationDuration = meta.vipPortal.celebrationDuration,
        vipFreePost = meta.configSnapshot.vipFreePost,
        adminKeys = meta.adminKeys,
        adminBlockedDevices = meta.configSnapshot.adminBlockedDevices,
        adminLockouts = meta.configSnapshot.adminLockouts,
        adminUsers = meta.adminUsers,
        usersLastSyncedMs = meta.usersLastSyncedMs,
        adminLockoutStatus = meta.authUi.adminLockoutStatus,
        isAdminSyncing = meta.configSnapshot.isAdminSyncing,
        adminNotice = meta.adminNotice,
        globalConfig = meta.configSnapshot.globalConfig,
        isAdminAuthInProgress = meta.authUi.isAdminAuthInProgress,
        showAdminLoginDialog = meta.authUi.showAdminLoginDialog,
        showAdminDialog = meta.authUi.showAdminDialog,
        showAuthCancelledDialog = meta.authUi.showAuthCancelledDialog,
        authCancelledDiagnostic = meta.authUi.authCancelledDiagnostic,
        nonAdminDeniedEmail = meta.authUi.nonAdminDeniedEmail,
        adminAuthError = meta.authUi.adminAuthError,
        adminOnlineLoginError = meta.authUi.adminOnlineLoginError,
        isAdminPasswordChanging = meta.configSnapshot.isAdminPasswordChanging,
        adminPasswordChangeError = meta.configSnapshot.adminPasswordChangeError,
        adminPasswordChangeSuccess = meta.configSnapshot.adminPasswordChangeSuccess,
        vaultSecretsStatus = meta.vaultUi.status,
        isVaultSecretsSaving = meta.vaultUi.isSaving,
        vaultSecretsError = meta.vaultUi.error,
        vaultSecretsSuccess = meta.vaultUi.success,
        currentSigningCertSha256 = currentSigningCertSha256,
        permanentLockReason = permLockReason,
        pyLockToolState = pyLockState,
        adminTamperAlerts = meta.vercelUi.tamperAlerts,
        vercelAdminSecrets = meta.vercelUi.secrets,
        vercelVerifyInProgress = meta.vercelUi.verifyInProgress,
        vercelVerifyMessage = meta.vercelUi.verifyMessage,
        vercelVerifyOk = meta.vercelUi.verifyOk,
        isTopNotificationDismissed = (dismissedNotifSig != null && dismissedNotifSig == curNotifSig),
        isGatewayConnected = gatewayConnected,
      )
    }.stateIn(
      scope = viewModelScope,
      started = SharingStarted.WhileSubscribed(5_000),
      initialValue = run {
        val initialCfg = globalConfigFlow.value
        val initSig = "${initialCfg.notifTitle}|${initialCfg.notifMessage}|${initialCfg.notifAccent}"
        val savedDismissedSig = dismissedTopNotifSignatureFlow.value
        val isHostRobolectric = com.example.security.NativeShieldBridge.isRobolectricHost()
        val initialLocalVip = if (isHostRobolectric) {
          repo.loadCurrentLocalVipAccess(deviceShieldId, deviceName)
        } else {
          VipAccessState(deviceShieldId = deviceShieldId, deviceName = deviceName)
        }
        PyRunnerUiState(
          hasOverlayPermission = overlayPermissionFlow.value,
          vipState = initialLocalVip,
          vipFreePost = vipFreePostFlow.value,
          globalConfig = initialCfg,
          adminLockoutStatus = adminLockoutStatusFlow.value,
          currentSigningCertSha256 = currentSigningCertSha256,
          permanentLockReason = IntegrityGuard.permanentLockReason.value,
          isTopNotificationDismissed = (savedDismissedSig != null && savedDismissedSig == initSig),
          isGatewayConnected = false,
        )
      },
    )

  init {
    applyTerminalBufferConfig(globalConfigFlow.value)
    isGatewayConnectedFlow.value = false
    if (com.example.security.NativeShieldBridge.isRobolectricHost()) {
      val integrityOk = IntegrityGuard.verifyOrExit(app)
      applyVerifiedVipState(repo.loadCurrentLocalVipAccess(deviceShieldId, deviceName))
      viewModelScope.launch {
        repo.flushPendingTamperReports(deviceShieldId, deviceName)
      }
      if (integrityOk) {
        PythonRuntimeManager.bootstrapRuntimePackagesIfNeeded(app)
        startElapsedAndVipCountdownTicker()
        refreshInitialStartupState()
      }
    } else {
      viewModelScope.launch {
        val startup = withContext(Dispatchers.IO) {
          DeviceStartupSnapshot(
            integrityOk = IntegrityGuard.verifyOrExit(app),
            localVip = repo.loadCurrentLocalVipAccess(deviceShieldId, deviceName),
          )
        }
        val integrityOk = startup.integrityOk
        val localVip = startup.localVip
        applyVerifiedVipState(localVip)
        launch(Dispatchers.IO) {
          repo.flushPendingTamperReports(deviceShieldId, deviceName)
        }
        if (integrityOk) {
          PythonRuntimeManager.bootstrapRuntimePackagesIfNeeded(app)
          launch(Dispatchers.IO) {
            PythonRuntimeManager.warmUpPythonRuntime(app)
          }
          startElapsedAndVipCountdownTicker()
          refreshInitialStartupState()
        } else if (IntegrityGuard.isServerSyncedLockOnly(app)) {
          refreshInitialStartupState()
        }
      }
    }
  }

  fun dismissTopNotification() {
    val cfg = globalConfigFlow.value
    val sig = "${cfg.notifTitle}|${cfg.notifMessage}|${cfg.notifAccent}"
    dismissedTopNotifSignatureFlow.value = sig
    repo.saveDismissedNotifSignature(sig)
  }

  fun retryPackageBootstrap() {
    PythonRuntimeManager.bootstrapRuntimePackagesIfNeeded(app, forceRetry = true)
  }

  fun dismissVipUnlockCelebration() {
    vipUnlockCelebrationKeyFlow.value = null
    vipUnlockCelebrationDurationFlow.value = ""
  }

  private fun applyTerminalBufferConfig(cfg: GlobalAppConfigRecord) {
    PythonRuntimeManager.setTerminalMaxLines(cfg.maxTerminalLines)
    PythonRuntimeManager.setTerminalAutoClear(cfg.autoClearTopLogs)
  }

  private suspend fun syncBlockedDeviceState(isAdmin: Boolean, force: Boolean) {
    val blockedRec = repo.checkBlockedDeviceRecordOnce(deviceShieldId, force = force)
    val rawBlocked = blockedRec?.blocked == true
    val blockReason = blockedRec?.reason.orEmpty()
    val blockedNow = rawBlocked && !isAdmin
    if (blockedNow) {
      repo.clearLocalVipGrant()
      PythonRuntimeManager.setVipAccessGrant(false, 0L, 0L)
      vipStateFlow.update {
        it.copy(
          vipActive = false,
          activeKey = "",
          expiresAtServerMs = 0L,
          remainingSeconds = 0L,
          totalDurationSeconds = 0L,
          isBlocked = true,
          blockReason = blockReason,
        )
      }
      if (PythonRuntimeManager.isSessionActive()) {
        PythonRuntimeManager.stopPythonSession(app, keepOverlayIfShowing = false)
      }
      if (blockedRec?.source == "TAMPER_SHIELD") {
        IntegrityGuard.triggerServerBanLock(
          context = app,
          reason = blockReason.ifBlank { "Device permanently banned due to app tampering." },
        )
      }
    } else {
      if (!isAdmin && IntegrityGuard.isServerSyncedLockOnly(app)) {
        IntegrityGuard.clearServerSyncedLockOnUnblock(app)
      }
      if (vipStateFlow.value.isBlocked) {
        vipStateFlow.update { it.copy(isBlocked = false, blockReason = "") }
      }
    }
  }

  private suspend fun syncNormalUserFromVercelAndApply(): Boolean {
    val wasVip = vipStateFlow.value.vipActive
    val syncRes = repo.syncNormalUserViaVercel(
      isVip = wasVip,
      activeKey = vipStateFlow.value.activeKey,
      deviceId = deviceShieldId,
      deviceName = deviceName,
    )
    if (!syncRes.ok) {
      vipErrorFlow.value = syncRes.errorMessage.ifBlank { "Failed to sync status." }
      return false
    }
    syncRes.config?.let {
      globalConfigFlow.value = it
      applyTerminalBufferConfig(it)
    }
    syncRes.post?.let { vipFreePostFlow.value = it }
    if (syncRes.blocked) {
      revokeLocalVipState()
      vipStateFlow.update { it.copy(isBlocked = true, blockReason = syncRes.blockReason) }
      if (isRunnerSessionCurrentlyActive()) {
        PythonRuntimeManager.stopSessionDueToWatchdog(app, syncRes.blockReason)
      }
      val rLower = syncRes.blockReason.lowercase()
      if (rLower.contains("tamper") || rLower.contains("crack") || rLower.contains("certificate") || rLower.contains("integrity")) {
        IntegrityGuard.triggerServerBanLock(
          context = app,
          reason = syncRes.blockReason.ifBlank { "Device permanently banned due to app tampering." },
        )
      }
      return true
    }
    if (IntegrityGuard.isServerSyncedLockOnly(app)) {
      IntegrityGuard.clearServerSyncedLockOnUnblock(app)
    }
    vipStateFlow.update { it.copy(isBlocked = false, blockReason = "") }
    if (wasVip && !syncRes.vipValid) {
      revokeLocalVipState()
      vipErrorFlow.value = syncRes.vipError.ifBlank { "VIP license expired or revoked." }
    } else if (syncRes.vipValid) {
      repo.markWatchdogPassed(wasVip)
      isGatewayConnectedFlow.value = true
    }
    return true
  }

  private fun refreshInitialStartupState() {
    viewModelScope.launch {
      val isOnlineAdmin = if (repo.currentOnlineSession() != null) {
        repo.verifyOnlineAdminSessionValid()
      } else {
        false
      }
      val isAdmin = isOnlineAdmin

      val localVip = repo.loadCurrentLocalVipAccess(
        deviceId = deviceShieldId,
        deviceName = deviceName,
        isAdminKnown = isAdmin,
        isGoogleAdminKnown = false,
      )
      applyVerifiedVipState(localVip)

      val gatewayConfigured = repo.hasConfiguredVercelGateway()
      if (!isAdmin && gatewayConfigured) {
        applyTerminalBufferConfig(globalConfigFlow.value)
        if (IntegrityGuard.isServerSyncedLockOnly(app)) {
          syncNormalUserFromVercelAndApply()
        }
        lastForegroundSyncMs = System.currentTimeMillis()
        launchGatewayVerification(
          stopSessionOnFailure = isRunnerSessionCurrentlyActive(),
          forceBypassCooldown = vipStateFlow.value.vipActive ||
            !repo.isWatchdogCooldownActive(false) ||
            IntegrityGuard.isServerSyncedLockOnly(app),
        )
        return@launch
      }

      // Admin or legacy fallback (no embedded gateway): fetch config/post adhering to TTLs
      val cfg = repo.fetchGlobalConfigOnce(force = false)
      globalConfigFlow.value = cfg
      applyTerminalBufferConfig(cfg)

      val post = repo.fetchVipFreePostOnce(force = false)
      vipFreePostFlow.value = post

      syncBlockedDeviceState(isAdmin = isAdmin, force = IntegrityGuard.isServerSyncedLockOnly(app))

      lastForegroundSyncMs = System.currentTimeMillis()
      if (isAdmin) {
        refreshAdminGatewayLiveStatus()
        repo.registerUserCheckInIfNeeded(
          deviceId = deviceShieldId,
          deviceName = deviceName,
          appVersion = BuildConfig.VERSION_NAME,
          vipActive = vipStateFlow.value.vipActive,
        )
        val afterCheckInCfg = repo.loadCachedGlobalConfig()
        if (afterCheckInCfg != globalConfigFlow.value) {
          globalConfigFlow.value = afterCheckInCfg
        }
        val alerts = repo.fetchAdminTamperAlertsOnce(false)
        adminTamperAlertsFlow.value = alerts
        maybeNotifyAdminOfUnreadTamperAlerts(alerts)
      } else {
        launchGatewayVerification(
          stopSessionOnFailure = isRunnerSessionCurrentlyActive(),
          forceBypassCooldown = vipStateFlow.value.vipActive ||
            !repo.isWatchdogCooldownActive(false) ||
            IntegrityGuard.isServerSyncedLockOnly(app),
        )
      }
    }
  }

  private fun refreshAdminGatewayLiveStatus() {
    viewModelScope.launch {
      isGatewayConnectedFlow.value = repo.pingVercelGatewayLive(deviceShieldId, deviceName)
    }
  }

  fun onAppForegrounded() {
    if (IntegrityGuard.permanentLockReason.value != null) return
    if (com.example.security.NativeShieldBridge.isRobolectricHost()) {
      if (!IntegrityGuard.verifyOrExit(app)) return
    } else {
      IntegrityGuard.verifyOrExitAsync(app)
    }
    val isAdmin = vipStateFlow.value.isAdmin
    val isVip = vipStateFlow.value.vipActive
    val gatewayConfigured = repo.hasConfiguredVercelGateway()

    viewModelScope.launch {
      repo.flushPendingTamperReports(deviceShieldId, deviceName)
      if (isAdmin || !gatewayConfigured) {
        if (IntegrityGuard.isServerSyncedLockOnly(app) || !gatewayConfigured) {
          syncBlockedDeviceState(isAdmin = isAdmin, force = IntegrityGuard.isServerSyncedLockOnly(app))
        }
      }
    }

    if (!isAdmin && gatewayConfigured) {
      if (repo.isWatchdogCooldownActive(isVip) && isGatewayConnectedFlow.value) {
        isGatewayConnectedFlow.value = true
      } else {
        isGatewayConnectedFlow.value = false
        launchGatewayVerification(stopSessionOnFailure = isRunnerSessionCurrentlyActive())
      }
      return
    }

    if (!isAdmin) {
      if (repo.isWatchdogCooldownActive(isVip) && isGatewayConnectedFlow.value) {
        isGatewayConnectedFlow.value = true
      } else {
        isGatewayConnectedFlow.value = false
        launchGatewayVerification(stopSessionOnFailure = isRunnerSessionCurrentlyActive())
      }
    } else {
      refreshAdminGatewayLiveStatus()
    }

    val nowMs = System.currentTimeMillis()
    if (nowMs - lastForegroundSyncMs < LocalVipVaultStore.CONFIG_TTL_MS) return
    lastForegroundSyncMs = nowMs
    viewModelScope.launch {
      val cfg = repo.fetchGlobalConfigOnce(force = false)
      globalConfigFlow.value = cfg
      applyTerminalBufferConfig(cfg)

      val post = repo.fetchVipFreePostOnce(force = false)
      vipFreePostFlow.value = post

      syncBlockedDeviceState(isAdmin = vipStateFlow.value.isAdmin, force = false)

      repo.registerUserCheckInIfNeeded(
        deviceId = deviceShieldId,
        deviceName = deviceName,
        appVersion = BuildConfig.VERSION_NAME,
        vipActive = vipStateFlow.value.vipActive,
      )
      val afterFgCheckInCfg = repo.loadCachedGlobalConfig()
      if (afterFgCheckInCfg != globalConfigFlow.value) {
        globalConfigFlow.value = afterFgCheckInCfg
      }
    }
  }

  private fun syncAdminLockoutFromServer() {
    viewModelScope.launch {
      adminLockoutStatusFlow.value = repo.syncAndCheckAdminLockoutStatus(deviceShieldId)
    }
  }

  private fun startElapsedAndVipCountdownTicker() {
    viewModelScope.launch {
      while (isActive) {
        val startedAt = PythonRuntimeManager.sessionStartMillis.value
        elapsedSecondsFlow.value =
          if (startedAt != null) ((System.currentTimeMillis() - startedAt) / 1000L).coerceAtLeast(0L)
          else 0L

        val curVip = vipStateFlow.value
        if (curVip.vipActive && curVip.expiresAtServerMs > 0L) {
          val wallEstimate = System.currentTimeMillis() + curVip.serverClockOffsetMs
          val monotonicEstimate = if (
            curVip.anchorServerMs > 0L &&
            curVip.anchorElapsedMs > 0L &&
            SystemClock.elapsedRealtime() >= curVip.anchorElapsedMs
          ) {
            curVip.anchorServerMs + (SystemClock.elapsedRealtime() - curVip.anchorElapsedMs)
          } else {
            0L
          }
          val effectiveNow = maxOf(wallEstimate, monotonicEstimate)
          val maxRemSec = LocalVipVaultStore.MAX_VIP_HOURS * 3600L + 120L
          val rem = ((curVip.expiresAtServerMs - effectiveNow) / 1000L).coerceAtLeast(0L)
          if (rem > maxRemSec && !curVip.isAdmin) {
            revokeLocalVipState()
            val banReason = "VIP countdown exceeded 30-day (720h) maximum limit."
            VipAndPresenceRepository.reportTamperBanAsync(app, banReason)
            IntegrityGuard.triggerServerBanLock(app, banReason)
          } else if (rem <= 0L || rem > maxRemSec) {
            revokeLocalVipState()
          } else if (rem != curVip.remainingSeconds) {
            vipStateFlow.update { it.copy(remainingSeconds = rem) }
          }
        }
        val latestVip = vipStateFlow.value
        if (
          !latestVip.isAdmin &&
          isGatewayConnectedFlow.value &&
          !repo.isWatchdogCooldownActive(latestVip.vipActive) &&
          gatewayVerifyJob?.isActive != true
        ) {
          isGatewayConnectedFlow.value = false
          launchGatewayVerification(stopSessionOnFailure = isRunnerSessionCurrentlyActive())
        }
        delay(1_000L)
      }
    }
  }

  fun onVipDialogOpened() {
    viewModelScope.launch {
      if (!vipStateFlow.value.isAdmin && repo.hasConfiguredVercelGateway()) {
        vipFreePostFlow.value = repo.loadCachedVipFreePost()
        val cachedCfg = repo.loadCachedGlobalConfig()
        globalConfigFlow.value = cachedCfg
        applyTerminalBufferConfig(cachedCfg)
        if (!repo.isWatchdogCooldownActive(vipStateFlow.value.vipActive) || !isGatewayConnectedFlow.value) {
          syncNormalUserFromVercelAndApply()
        }
        return@launch
      }
      val post = repo.fetchVipFreePostOnce(force = false)
      vipFreePostFlow.value = post
      val cfg = repo.fetchGlobalConfigOnce(force = false)
      globalConfigFlow.value = cfg
      applyTerminalBufferConfig(cfg)
    }
  }

  fun refreshVipPortalStatus() {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (isVipSyncingFlow.value) return
    isVipSyncingFlow.value = true
    vipErrorFlow.value = null
    viewModelScope.launch {
      try {
        if (!vipStateFlow.value.isAdmin && repo.hasConfiguredVercelGateway()) {
          syncNormalUserFromVercelAndApply()
          return@launch
        }

        val cfg = repo.fetchGlobalConfigOnce(force = true)
        globalConfigFlow.value = cfg
        applyTerminalBufferConfig(cfg)

        val post = repo.fetchVipFreePostOnce(force = true)
        vipFreePostFlow.value = post

        if (vipStateFlow.value.vipActive) {
          repo.verifyVipAccessOnlineOnce(deviceShieldId, deviceName).onSuccess { verified ->
            applyVerifiedVipState(verified)
          }.onFailure { err ->
            vipErrorFlow.value = err.localizedMessage ?: "Failed to sync VIP status."
          }
        } else {
          val (rawBlocked, blockReason) = repo.checkBlockedStatusOnce(deviceShieldId, force = true)
          val blockedNow = rawBlocked && !vipStateFlow.value.isAdmin
          vipStateFlow.update {
            it.copy(
              isBlocked = blockedNow,
              blockReason = if (blockedNow) blockReason else "",
            )
          }
        }
      } finally {
        isVipSyncingFlow.value = false
      }
    }
  }

  private fun applyVerifiedVipState(verified: VipAccessState) {
    vipStateFlow.value = verified
    PythonRuntimeManager.setVipAccessGrant(
      active = verified.vipActive,
      expiresAtServerMs = verified.expiresAtServerMs,
      serverClockOffsetMs = verified.serverClockOffsetMs,
      anchorServerMs = verified.anchorServerMs,
      anchorElapsedMs = if (verified.anchorElapsedMs > 0L) verified.anchorElapsedMs else SystemClock.elapsedRealtime(),
      vipKeyId = verified.activeKey,
    )
  }

  private fun revokeLocalVipState() {
    repo.clearLocalVipGrant()
    PythonRuntimeManager.setVipAccessGrant(false, 0L, 0L)
    vipStateFlow.update {
      it.copy(
        vipActive = false,
        activeKey = "",
        expiresAtServerMs = 0L,
        remainingSeconds = 0L,
        totalDurationSeconds = 0L,
      )
    }
    if (!vipStateFlow.value.isAdmin && !repo.isWatchdogCooldownActive(false)) {
      isGatewayConnectedFlow.value = false
    }
  }

  private fun revokeOnlineAdminStateDueToSessionExpiry() {
    clearAdminLists()
    showAdminDialogFlow.value = false
    vipStateFlow.update { it.copy(isAdmin = false, adminEmail = "") }
    adminOnlineLoginErrorFlow.value =
      "Admin password changed or session expired. Please sign in again."
  }

  private fun clearAdminLists() {
    adminKeysFlow.value = emptyList()
    adminBlockedDevicesFlow.value = emptyList()
    adminLockoutsFlow.value = emptyList()
    adminTamperAlertsFlow.value = emptyList()
    adminUsersFlow.value = emptyList()
    vercelAdminSecretsFlow.value = VercelAdminSecrets()
    vercelVerifyMessageFlow.value = null
    vercelVerifyOkFlow.value = null
    vaultSecretsStatusFlow.value = AdminVaultSecretsStatus()
    vaultSecretsErrorFlow.value = null
    vaultSecretsSuccessFlow.value = null
  }

  fun refreshAdminDashboardData(showNotice: Boolean = false) {
    if (!vipStateFlow.value.isAdmin) return
    if (isAdminSyncingFlow.value && !showNotice) return
    isAdminSyncingFlow.value = true
    viewModelScope.launch {
      try {
        val valid = repo.verifyOnlineAdminSessionValid()
        if (!valid) {
          revokeOnlineAdminStateDueToSessionExpiry()
          return@launch
        }
        val gatewayConfigured = repo.hasConfiguredVercelGateway()
        if (!gatewayConfigured) {
          val cfg = repo.fetchGlobalConfigOnce(force = true)
          globalConfigFlow.value = cfg
          applyTerminalBufferConfig(cfg)

          val post = repo.fetchVipFreePostOnce(force = true)
          vipFreePostFlow.value = post
        }

        repo.fetchAdminDashboardData(forceUsers = showNotice).onSuccess { snap ->
          if (gatewayConfigured) {
            val syncedCfg = repo.loadCachedGlobalConfig()
            globalConfigFlow.value = syncedCfg
            applyTerminalBufferConfig(syncedCfg)
            vipFreePostFlow.value = repo.loadCachedVipFreePost()
          }
          adminKeysFlow.value = snap.keys
          adminBlockedDevicesFlow.value = snap.blockedDevices
          adminLockoutsFlow.value = snap.lockouts
          adminTamperAlertsFlow.value = snap.tamperAlerts
          adminUsersFlow.value = snap.users
          usersLastSyncedMsFlow.value = snap.usersCachedAtMs
          maybeNotifyAdminOfUnreadTamperAlerts(snap.tamperAlerts)
          if (showNotice) {
            val lockedCount = snap.lockouts.count { it.locked }
            val unreadAlerts = snap.tamperAlerts.count { !it.read }
            adminNoticeFlow.value =
              "Synced ${snap.keys.size} keys, ${snap.users.size} all users, ${snap.blockedDevices.size} blocked, $lockedCount lockouts, $unreadAlerts tamper alerts."
          }
        }.onFailure { err ->
          if (err is AdminSessionExpiredException) {
            revokeOnlineAdminStateDueToSessionExpiry()
            return@launch
          }
          if (showNotice) {
            adminNoticeFlow.value = err.localizedMessage ?: "Failed to sync Admin data."
          }
        }

        repo.loadAdminRuntimeVaultSecrets().onSuccess { vaultStatus ->
          vaultSecretsStatusFlow.value = vaultStatus
        }
        vercelAdminSecretsFlow.value = repo.loadVercelAdminSecrets()
      } finally {
        isAdminSyncingFlow.value = false
      }
    }
  }

  fun adminForceSyncUsers() {
    if (!vipStateFlow.value.isAdmin || isAdminSyncingFlow.value) return
    isAdminSyncingFlow.value = true
    viewModelScope.launch {
      try {
        val (users, cachedAt) = repo.fetchAdminUsersDirectoryOnce(force = true)
        adminUsersFlow.value = users
        usersLastSyncedMsFlow.value = cachedAt
        adminNoticeFlow.value = "Refreshed All Users (${users.size}) from Vercel."
      } catch (e: Exception) {
        adminNoticeFlow.value = e.localizedMessage ?: "Failed to sync users directory."
      } finally {
        isAdminSyncingFlow.value = false
      }
    }
  }

  fun onHeaderLoginClicked() {
    if (vipStateFlow.value.isAdmin) {
      openAdminDialog()
      return
    }
    adminOnlineLoginErrorFlow.value = null
    showAdminLoginDialogFlow.value = true
    syncAdminLockoutFromServer()
  }

  fun dismissAdminLoginDialog() {
    if (!isAdminAuthInProgressFlow.value) {
      showAdminLoginDialogFlow.value = false
      adminOnlineLoginErrorFlow.value = null
    }
  }

  fun clearAdminOnlineLoginError() {
    adminOnlineLoginErrorFlow.value = null
  }

  fun loginAdminWithOnlineCredentials(
    rawEmail: String,
    rawPassword: String,
  ) {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (adminLockoutStatusFlow.value.locked) {
      adminOnlineLoginErrorFlow.value =
        "This device is permanently blocked from Admin Panel login after 5 failed attempts."
      return
    }
    val cleanEmail = rawEmail.trim()
    if (cleanEmail.isEmpty()) {
      adminOnlineLoginErrorFlow.value = "Please enter the Admin Email address."
      return
    }
    if (rawPassword.isEmpty()) {
      adminOnlineLoginErrorFlow.value = "Please enter your Admin password."
      return
    }
    if (isAdminAuthInProgressFlow.value) return

    adminOnlineLoginErrorFlow.value = null
    isAdminAuthInProgressFlow.value = true

    viewModelScope.launch {
      when (
        val outcome = repo.signInAdminWithOnlineCredentials(
          rawEmail = cleanEmail,
          rawPassword = rawPassword,
          deviceId = deviceShieldId,
          deviceName = deviceName,
        )
      ) {
        is AdminOnlineLoginOutcome.Success -> {
          adminLockoutStatusFlow.value = AdminLockoutStatus()
          adminOnlineLoginErrorFlow.value = null
          showAdminLoginDialogFlow.value = false
          globalConfigFlow.value = repo.loadCachedGlobalConfig()
          handleAdminSignedIn(email = outcome.session.adminEmail)
        }
        is AdminOnlineLoginOutcome.NotAdminEmail -> {
          isAdminAuthInProgressFlow.value = false
          adminLockoutStatusFlow.value = AdminLockoutStatus(
            failedAttempts = outcome.attempts,
            locked = outcome.locked,
            reason = "Unauthorized Admin email attempt",
          )
          if (outcome.locked) {
            adminOnlineLoginErrorFlow.value =
              "Device permanently blocked from Admin login after 5 failed attempts."
          } else {
            showAdminLoginDialogFlow.value = false
            nonAdminDeniedEmailFlow.value = outcome.email.ifBlank { "Unauthorized Email" }
          }
        }
        is AdminOnlineLoginOutcome.WrongPassword -> {
          isAdminAuthInProgressFlow.value = false
          adminLockoutStatusFlow.value = AdminLockoutStatus(
            failedAttempts = outcome.attempts,
            locked = outcome.locked,
            reason = outcome.message,
          )
          adminOnlineLoginErrorFlow.value = outcome.message
        }
        is AdminOnlineLoginOutcome.DeviceLocked -> {
          isAdminAuthInProgressFlow.value = false
          adminLockoutStatusFlow.value = AdminLockoutStatus(
            failedAttempts = outcome.attempts,
            locked = true,
            reason = outcome.message,
          )
          adminOnlineLoginErrorFlow.value = outcome.message
        }
        is AdminOnlineLoginOutcome.NetworkOrConfigError -> {
          isAdminAuthInProgressFlow.value = false
          adminOnlineLoginErrorFlow.value = outcome.message
        }
      }
    }
  }

  private fun handleAdminSignedIn(email: String) {
    isAdminAuthInProgressFlow.value = false
    showAuthCancelledDialogFlow.value = false
    authCancelledDiagnosticFlow.value = null
    val curLock = adminLockoutStatusFlow.value
    if (!curLock.locked && curLock.failedAttempts > 0) {
      viewModelScope.launch {
        repo.unlockAdminLockout(deviceShieldId, deviceName)
        adminLockoutStatusFlow.value = AdminLockoutStatus()
      }
    }
    vipStateFlow.update {
      it.copy(
        isAdmin = true,
        isGoogleAdmin = false,
        adminEmail = email,
        isBlocked = false,
        blockReason = "",
      )
    }
    isGatewayConnectedFlow.value = false
    refreshAdminGatewayLiveStatus()
    showAdminDialogFlow.value = true
    refreshAdminDashboardData(showNotice = false)
  }

  fun changeAdminOnlinePassword(
    currentPassword: String,
    newPassword: String,
    confirmPassword: String,
  ) {
    adminPasswordChangeErrorFlow.value = null
    adminPasswordChangeSuccessFlow.value = null
    if (currentPassword.isEmpty()) {
      adminPasswordChangeErrorFlow.value = "Please enter your current password."
      return
    }
    if (newPassword.length < 6) {
      adminPasswordChangeErrorFlow.value = "New password must be at least 6 characters long."
      return
    }
    if (newPassword != confirmPassword) {
      adminPasswordChangeErrorFlow.value = "New passwords do not match."
      return
    }
    if (isAdminPasswordChangingFlow.value) return
    isAdminPasswordChangingFlow.value = true

    viewModelScope.launch {
      val result = repo.changeAdminOnlinePassword(
        currentPassword = currentPassword,
        newPassword = newPassword,
        deviceId = deviceShieldId,
        deviceName = deviceName,
      )
      isAdminPasswordChangingFlow.value = false
      result.onSuccess {
        adminPasswordChangeSuccessFlow.value =
          "Password updated on Vercel! All other sessions invalidated."
        adminNoticeFlow.value = "Admin password rotated successfully."
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminPasswordChangeErrorFlow.value =
          err.localizedMessage ?: "Failed to update password."
      }
    }
  }

  fun clearAdminPasswordChangeMessages() {
    adminPasswordChangeErrorFlow.value = null
    adminPasswordChangeSuccessFlow.value = null
  }

  fun clearVercelVerifyMessages() {
    vercelVerifyMessageFlow.value = null
    vercelVerifyOkFlow.value = null
  }

  fun saveVercelSetupDraft(
    rawUrl: String,
    hmacSecret: String,
    requestPass: String,
    adminSecret: String,
    masterKey: String,
    usingBuiltinPassport: Boolean = false,
  ) {
    if (!vipStateFlow.value.isAdmin) return
    val current = vercelAdminSecretsFlow.value
    val updated = current.copy(
      endpointUrl = rawUrl.trim(),
      hmacSecret = hmacSecret.trim(),
      requestPass = requestPass.trim(),
      adminSecret = adminSecret.trim(),
      masterKey = masterKey.trim(),
      usingBuiltinPassport = usingBuiltinPassport,
    )
    vercelAdminSecretsFlow.value = updated
    repo.saveAdminVercelDraft(updated)
  }

  fun resetVercelToBuiltinPassport(currentUrl: String) {
    if (!vipStateFlow.value.isAdmin) return
    val next = repo.resetVercelToBuiltinPassport(currentUrl)
    if (next == null) {
      vercelVerifyOkFlow.value = false
      vercelVerifyMessageFlow.value = "Failed to load native .so Hidden Passport (verify app integrity)."
      return
    }
    vercelAdminSecretsFlow.value = next
    vercelVerifyOkFlow.value = null
    vercelVerifyMessageFlow.value = "Native libariyan_shield.so Hidden Passport restored."
    adminNoticeFlow.value = "Built-in .so Hidden Passport active — paste Vercel URL & tap Verify!"
  }

  fun verifyAndPinVercelEndpoint(
    rawUrl: String,
    hmacSecret: String = "",
    requestPass: String = "",
    adminSecret: String = "",
    masterKey: String = "",
  ) {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (!vipStateFlow.value.isAdmin) return
    if (vercelVerifyInProgressFlow.value) return
    vercelVerifyInProgressFlow.value = true
    vercelVerifyOkFlow.value = null
    vercelVerifyMessageFlow.value = "1/4 · Verifying Vercel Gateway with .so Hidden Passport…"

    viewModelScope.launch {
      val builtin = repo.resolveBuiltinGatewayCredentials()
      val cleanUrl = rawUrl.trim()
        .ifBlank { repo.resolveEffectiveVercelEndpoint(globalConfigFlow.value) }
      val currentSecrets = vercelAdminSecretsFlow.value
      val inputsMatchBuiltin = builtin != null &&
        hmacSecret.trim() == builtin.hmacSecret &&
        requestPass.trim() == builtin.requestPass &&
        adminSecret.trim() == builtin.adminSecret
      val hasExplicitCustomArgs = hmacSecret.isNotBlank() || requestPass.isNotBlank() || adminSecret.isNotBlank()
      val useBuiltin = if (hasExplicitCustomArgs) {
        inputsMatchBuiltin
      } else {
        currentSecrets.usingBuiltinPassport || currentSecrets.hmacSecret.isBlank()
      }

      if (useBuiltin && builtin == null) {
        vercelVerifyInProgressFlow.value = false
        vercelVerifyOkFlow.value = false
        vercelVerifyMessageFlow.value = "Native .so Hidden Passport unavailable (security check failed)."
        return@launch
      }

      val cleanHmac = if (useBuiltin && builtin != null) {
        builtin.hmacSecret
      } else {
        hmacSecret.trim().ifBlank { currentSecrets.hmacSecret }
      }
      val cleanReqPass = if (useBuiltin && builtin != null) {
        builtin.requestPass
      } else {
        requestPass.trim().ifBlank { currentSecrets.requestPass }
      }
      val cleanAdmin = if (useBuiltin && builtin != null) {
        builtin.adminSecret
      } else {
        adminSecret.trim().ifBlank { currentSecrets.adminSecret }
      }
      val cleanMaster = if (useBuiltin && builtin != null) {
        builtin.masterKey
      } else {
        masterKey.trim().ifBlank { currentSecrets.masterKey }
      }

      val pendingDraft = currentSecrets.copy(
        endpointUrl = cleanUrl,
        hmacSecret = cleanHmac,
        requestPass = cleanReqPass,
        adminSecret = cleanAdmin,
        masterKey = cleanMaster,
        usingBuiltinPassport = useBuiltin,
      )
      vercelAdminSecretsFlow.value = pendingDraft
      repo.saveAdminVercelDraft(pendingDraft)

      val res = withContext(Dispatchers.IO) {
        VercelApiClient.verifyAndPinEndpoint(
          rawUrl = cleanUrl,
          hmacSecret = cleanHmac,
          adminSecret = cleanAdmin,
          requestPass = cleanReqPass,
        )
      }
      if (!res.ok) {
        isGatewayConnectedFlow.value = false
        vercelVerifyInProgressFlow.value = false
        vercelVerifyOkFlow.value = false
        vercelVerifyMessageFlow.value = res.message
        return@launch
      }

      isGatewayConnectedFlow.value = true
      vercelVerifyMessageFlow.value = "2/4 · SSL/TLS SPKI Pin & Hidden Passport confirmed…"
      vercelVerifyMessageFlow.value = "3/4 · Syncing API & TLS Pin via Vercel Gateway…"
      val saveRes = repo.saveVerifiedVercelConfig(
        normalizedUrl = res.normalizedUrl,
        certPinsCsv = res.certPinsCsv,
        hmacSecret = cleanHmac,
        requestPass = cleanReqPass,
        adminSecret = cleanAdmin,
        currentConfig = globalConfigFlow.value,
      )
      if (saveRes.isFailure) {
        vercelVerifyInProgressFlow.value = false
        vercelVerifyOkFlow.value = false
        vercelVerifyMessageFlow.value = saveRes.exceptionOrNull()?.localizedMessage
          ?: "Failed to save Vercel Gateway config."
        return@launch
      }

      val updatedCfg = saveRes.getOrThrow()
      globalConfigFlow.value = updatedCfg
      val savedSecrets = VercelAdminSecrets(
        endpointUrl = updatedCfg.vercelApiUrl,
        certPinsCsv = updatedCfg.vercelCertPins,
        hmacSecret = updatedCfg.vercelHmacKey.ifBlank { cleanHmac },
        requestPass = updatedCfg.vercelRequestPass.ifBlank { cleanReqPass },
        adminSecret = cleanAdmin,
        masterKey = cleanMaster,
        usingBuiltinPassport = useBuiltin,
      )
      vercelAdminSecretsFlow.value = savedSecrets
      repo.saveAdminVercelDraft(savedSecrets)

      // Stage 4: Automatically seal & sync Free/VIP archive vault passwords through the new Vercel API
      val vault = vaultSecretsStatusFlow.value
      var vaultAutoSealed = false
      var vaultWarning = ""
      if (vault.freePassword.isNotBlank() && vault.vipPassword.isNotBlank()) {
        vercelVerifyMessageFlow.value = "4/4 · Sealing Free & VIP Vault keys into Vercel API…"
        val sealRes = repo.saveAdminRuntimeVaultPasswords(
          freePassword = vault.freePassword,
          vipPassword = vault.vipPassword,
          currentConfig = updatedCfg,
          vercelAdminSecret = cleanAdmin,
        )
        sealRes.onSuccess { newStatus ->
          vaultSecretsStatusFlow.value = newStatus
          vaultAutoSealed = newStatus.sealedByVercel
          globalConfigFlow.value = repo.loadCachedGlobalConfig().copy(
            vercelApiUrl = updatedCfg.vercelApiUrl,
            vercelCertPins = updatedCfg.vercelCertPins,
            freeVaultVersion = newStatus.freeVaultVersion,
            vipVaultVersion = newStatus.vipVaultVersion,
          )
        }.onFailure { err ->
          vaultWarning = err.localizedMessage ?: "Vault auto-seal warning"
        }
      }

      vercelVerifyInProgressFlow.value = false
      if (vaultWarning.isNotBlank()) {
        vercelVerifyOkFlow.value = true
        vercelVerifyMessageFlow.value =
          "API & TLS Pin configured! (Vault warning: $vaultWarning)"
        adminNoticeFlow.value = "Vercel V5 API & TLS Pin configured (check Vault password sync)."
      } else {
        vercelVerifyOkFlow.value = true
        vercelVerifyMessageFlow.value = if (vaultAutoSealed) {
          "100% auto-setup complete! .so Hidden Passport, API, TLS Pin, Web Admin Panel & Free/VIP Vault all synced."
        } else {
          "Verified & TLS Pinned! Optionally save Free/VIP Vault keys below or run passwordless .a9xbd files directly."
        }
        adminNoticeFlow.value = "Vercel V5 API verified, configured & TLS pinned across all V5 apps!"
      }
    }
  }

  fun markTamperAlertRead(alertId: String) {
    if (!vipStateFlow.value.isAdmin) return
    viewModelScope.launch {
      repo.markTamperAlertRead(alertId).onSuccess {
        adminTamperAlertsFlow.update { list ->
          list.map { if (it.id == alertId || it.alertId == alertId) it.copy(read = true) else it }
        }
      }
    }
  }

  fun dismissTamperAlert(alertId: String) {
    if (!vipStateFlow.value.isAdmin) return
    viewModelScope.launch {
      repo.deleteTamperAlert(alertId).onSuccess {
        adminTamperAlertsFlow.update { list ->
          list.filterNot { it.id == alertId || it.alertId == alertId }
        }
        adminNoticeFlow.value = "Tamper alert cleared."
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to dismiss alert."
      }
    }
  }

  private fun maybeNotifyAdminOfUnreadTamperAlerts(alerts: List<TamperAlertRecord>) {
    val unread = alerts.filter { !it.read && it.id !in notifiedTamperAlertIds }
    if (unread.isEmpty()) return
    unread.forEach { notifiedTamperAlertIds.add(it.id) }
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val perm = ContextCompat.checkSelfPermission(app, Manifest.permission.POST_NOTIFICATIONS)
        if (perm != PackageManager.PERMISSION_GRANTED) return
      }
      val nm = app.getSystemService(NotificationManager::class.java) ?: return
      val channelId = "ariyan_admin_alerts_v5"
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        val ch = NotificationChannel(
          channelId,
          "Admin Intruder Alerts",
          NotificationManager.IMPORTANCE_HIGH,
        ).apply {
          description = "Notifies Admin when a device triggers Tamper Shield lock"
        }
        nm.createNotificationChannel(ch)
      }
      val latest = unread.first()
      val count = unread.size
      val title = if (count == 1) {
        "Tamper Blocked: ${latest.deviceName.ifBlank { "Unknown Device" }}"
      } else {
        "$count New Tamper Intruders Blocked"
      }
      val body = "${latest.reason} (ID ${latest.deviceId.take(10).uppercase()})"
      val notif = NotificationCompat.Builder(app, channelId)
        .setSmallIcon(R.mipmap.ic_launcher)
        .setContentTitle(title)
        .setContentText(body)
        .setStyle(NotificationCompat.BigTextStyle().bigText(body))
        .setPriority(NotificationCompat.PRIORITY_HIGH)
        .setAutoCancel(true)
        .build()
      nm.notify(9506, notif)
      AppSoundEngine.playNotificationChime(app)
    } catch (_: Throwable) {
    }
  }

  fun onScriptUriPickedForPyLock(uri: Uri) {
    pyLockToolFlow.update {
      it.copy(
        isProcessing = true,
        syntaxMessage = "Uploading file…",
        encryptedCode = "",
        outputBytes = ByteArray(0),
        outputFileName = "",
        error = null,
        success = null,
      )
    }
    viewModelScope.launch {
      val readRes = withContext(Dispatchers.IO) {
        runCatching {
          var displayName = "file.bin"
          app.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
              val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
              if (idx >= 0) {
                displayName = cursor.getString(idx).orEmpty().ifBlank { displayName }
              }
            }
          }
          val bytes = app.contentResolver.openInputStream(uri)?.use { stream ->
            stream.readBytes()
          } ?: ByteArray(0)
          require(bytes.isNotEmpty()) { "Selected file is empty." }
          require(bytes.size <= 10 * 1024 * 1024) { "File is too large (max 10 MB)." }
          displayName to bytes
        }
      }
      readRes.onSuccess { (name, bytes) ->
        onAnyFilePickedForLock(name, bytes)
      }.onFailure { err ->
        pyLockToolFlow.update {
          it.copy(
            isProcessing = false,
            error = err.localizedMessage ?: "Could not upload selected file.",
          )
        }
      }
    }
  }

  fun onAnyFilePickedForLock(rawFileName: String, rawBytes: ByteArray) {
    val cleanName = rawFileName.trim().ifBlank { "file.bin" }
    if (rawBytes.isEmpty()) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        error = "Selected file is empty.",
      )
      return
    }
    if (rawBytes.size > 10 * 1024 * 1024) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        error = "File is too large (max 10 MB).",
      )
      return
    }

    val (isA9xBlob, isA9xbdBlob) = run {
      val mk = com.example.python.RuntimeVault.resolveAppExclusiveMasterKey(app)
      if (mk != null) {
        try {
          PyLockCipher.isA9xBytes(rawBytes, mk) to PyLockCipher.isA9xbdBytes(rawBytes, mk)
        } finally {
          mk.fill(0)
        }
      } else {
        false to false
      }
    }
    if (isA9xBlob) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = false,
        isAlreadyLockedFile = true,
        detectedLockFormat = "A9X (App-Exclusive Stealth · No Pass)",
        syntaxValid = true,
        syntaxMessage = ".A9X opaque stealth container detected — tap Unlock (bound to native .so shield)",
      )
      return
    }
    if (isA9xbdBlob) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = false,
        isAlreadyLockedFile = true,
        detectedLockFormat = "A9XBD (App-Exclusive Stealth · No Pass)",
        syntaxValid = true,
        syntaxMessage = ".a9xbd opaque stealth container detected — tap Unlock (bound to native .so shield)",
      )
      return
    }

    if (PyLockCipher.isArAppBytes(rawBytes)) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = false,
        isAlreadyLockedFile = true,
        detectedLockFormat = "ARAPP501 (App-Exclusive · No Pass)",
        syntaxValid = true,
        syntaxMessage = "ARAPP501 App-Only locked file detected — tap Unlock (bound to this app's .so shield)",
      )
      return
    }

    if (PyLockCipher.isArLockBytes(rawBytes)) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = false,
        isAlreadyLockedFile = true,
        detectedLockFormat = "ARLOCK01 (AES-256-GCM)",
        syntaxValid = true,
        syntaxMessage = "ARLOCK01 encrypted vault detected — select password & tap Unlock",
      )
      return
    }

    val isPyExt = cleanName.endsWith(".py", ignoreCase = true)
    val decodedText = if (rawBytes.size <= 2_000_000) {
      String(rawBytes, Charsets.UTF_8).removePrefix("\uFEFF")
    } else {
      ""
    }
    if (
      decodedText.isNotEmpty() &&
      PyLockCipher.isStealthA9xScript(decodedText)
    ) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceContent = decodedText,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = true,
        isAlreadyLockedFile = true,
        detectedLockFormat = "APP_PY_SHIELD (.py A9X V11 App-Only)",
        syntaxValid = true,
        syntaxMessage = "Protected A9X V11 Python script (.py) detected — tap Unlock & Verify",
      )
      return
    }
    if (decodedText.isNotEmpty() && PyLockCipher.isArAppScript(decodedText)) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceContent = decodedText,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = true,
        isAlreadyLockedFile = true,
        detectedLockFormat = "ARAPP501 (.py App-Exclusive · No Pass)",
        syntaxValid = true,
        syntaxMessage = "ARAPP501 App-Only Python script detected — blocked outside app; tap Unlock",
      )
      return
    }
    if (decodedText.isNotEmpty() && PyLockCipher.isPyLockScript(decodedText)) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceContent = decodedText,
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = true,
        isAlreadyLockedFile = true,
        detectedLockFormat = "PYLOCK01 (Python Shield)",
        syntaxValid = true,
        syntaxMessage = "PYLOCK01 locked Python script detected — select password & tap Unlock",
      )
      return
    }

    if (!isPyExt) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        sourceContent = "",
        sourceRawBytes = rawBytes,
        sourceBytes = rawBytes.size,
        isPythonFile = false,
        isAlreadyLockedFile = false,
        detectedLockFormat = "APP_ONLY (.A9X Vault)",
        syntaxValid = true,
        syntaxMessage = "Ready to lock with App-Only .A9X Hidden Shield",
      )
      return
    }

    if (decodedText.isBlank()) {
      pyLockToolFlow.value = PyLockToolState(
        sourceFileName = cleanName,
        error = "Selected Python file is empty or unreadable.",
      )
      return
    }
    pyLockToolFlow.value = PyLockToolState(
      sourceFileName = cleanName,
      sourceContent = decodedText,
      sourceRawBytes = rawBytes,
      sourceBytes = rawBytes.size,
      isPythonFile = true,
      isAlreadyLockedFile = false,
      detectedLockFormat = "APP_ONLY (.py / .A9X)",
      syntaxValid = false,
      syntaxMessage = "Checking Python syntax & code integrity…",
      isProcessing = true,
    )
    viewModelScope.launch {
      val checkRes = withContext(Dispatchers.Default) {
        PythonRuntimeManager.validatePythonSyntax(app, decodedText)
      }
      val isOk = checkRes == "OK"
      pyLockToolFlow.update {
        it.copy(
          isProcessing = false,
          syntaxValid = isOk,
          syntaxMessage = if (isOk) "Python syntax valid (App-Only Shield ready)" else checkRes,
          error = if (isOk) null else checkRes,
        )
      }
    }
  }

  fun onScriptPickedForPyLock(rawFileName: String, rawContent: String) {
    val cleanName = rawFileName.trim().ifBlank { "main3.py" }
    val normalizedName = if (cleanName.endsWith(".py", ignoreCase = true)) cleanName else "$cleanName.py"
    onAnyFilePickedForLock(normalizedName, rawContent.removePrefix("\uFEFF").toByteArray(Charsets.UTF_8))
  }

  fun downloadLockedPyScriptToDownloads(onNeedSafFallback: (fileName: String, mimeType: String) -> Unit) {
    val cur = pyLockToolFlow.value
    val payloadBytes = if (cur.outputBytes.isNotEmpty()) {
      cur.outputBytes
    } else if (cur.encryptedCode.isNotEmpty()) {
      cur.encryptedCode.toByteArray(Charsets.UTF_8)
    } else {
      return
    }
    val fileName = cur.outputFileName.ifBlank { "locked_file.arlock" }
    val mimeType = cur.outputMimeType.ifBlank { "application/octet-stream" }
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
      onNeedSafFallback(fileName, mimeType)
      return
    }
    pyLockToolFlow.update { it.copy(isProcessing = true, error = null) }
    viewModelScope.launch {
      val res = withContext(Dispatchers.IO) {
        runCatching {
          val resolver = app.contentResolver
          val uniqueName = fileName
          val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, uniqueName)
            put(MediaStore.Downloads.MIME_TYPE, mimeType)
            put(
              MediaStore.Downloads.RELATIVE_PATH,
              "${Environment.DIRECTORY_DOWNLOADS}/ARIYAN_LOCKED",
            )
            put(MediaStore.Downloads.IS_PENDING, 1)
          }
          val itemUri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: error("MediaStore insert returned null")
          try {
            resolver.openOutputStream(itemUri)?.use { out ->
              out.write(payloadBytes)
              out.flush()
            } ?: error("Cannot open Downloads output stream")
            val readyValues = ContentValues().apply {
              put(MediaStore.Downloads.IS_PENDING, 0)
            }
            resolver.update(itemUri, readyValues, null, null)
          } catch (writeErr: Throwable) {
            runCatching { resolver.delete(itemUri, null, null) }
            throw writeErr
          }
          uniqueName
        }
      }
      res.onSuccess { savedName ->
        pyLockToolFlow.update {
          it.copy(
            isProcessing = false,
            error = null,
            success = "Saved directly to Downloads/ARIYAN_LOCKED/$savedName",
          )
        }
        adminNoticeFlow.value = "Saved $savedName to Downloads/ARIYAN_LOCKED/"
      }.onFailure {
        pyLockToolFlow.update { it.copy(isProcessing = false) }
        onNeedSafFallback(fileName, mimeType)
      }
    }
  }

  private fun resolveSelectedLockPassword(
    mode: PyLockPasswordMode,
    customPassword: String,
  ): Pair<String?, String?> {
    if (
      mode == PyLockPasswordMode.APP_EXCLUSIVE ||
      mode == PyLockPasswordMode.STEALTH_PY_A9X ||
      mode == PyLockPasswordMode.APP_OPAQUE_A9XBD
    ) {
      return "" to null
    }
    val password = customPassword.trim()
    if (password.length < 4) {
      return null to "Password must be at least 4 characters long."
    }
    return password to null
  }

  fun encryptSelectedScriptWithPyLock(
    mode: PyLockPasswordMode,
    @Suppress("UNUSED_PARAMETER") customPassword: String = "",
    keepExactName: Boolean = false,
    validityDays: Int = 30,
  ) {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (!vipStateFlow.value.isAdmin) return
    val current = pyLockToolFlow.value
    if (current.sourceRawBytes.isEmpty() && current.sourceContent.isBlank()) {
      pyLockToolFlow.update { it.copy(error = "Please upload a file first.") }
      return
    }
    if (current.isPythonFile && !current.syntaxValid) {
      pyLockToolFlow.update { it.copy(error = current.syntaxMessage.ifBlank { "Fix Python syntax error first." }) }
      return
    }
    if (current.isProcessing) return
    pyLockToolFlow.update { it.copy(isProcessing = true, error = null, success = null) }

    val safeValidityDays = if (validityDays <= 0) 0 else validityDays.coerceIn(1, 3650)
    val validityLabel = if (safeValidityDays <= 0) "Lifetime" else "${safeValidityDays}d"
    val baseName = current.sourceFileName.ifBlank { "file.bin" }
    val usePyLockFormat = current.isPythonFile && !current.isAlreadyLockedFile && current.sourceContent.isNotBlank()
    val useStealthPyShield = usePyLockFormat && mode == PyLockPasswordMode.STEALTH_PY_A9X
    val useOpaqueA9xbd = mode == PyLockPasswordMode.APP_OPAQUE_A9XBD

    viewModelScope.launch {
      if (useStealthPyShield) {
        val outName = if (keepExactName || baseName.startsWith("protected_", ignoreCase = true)) {
          baseName
        } else {
          "protected_$baseName"
        }
        val result = withContext(Dispatchers.Default) {
          runCatching {
            val shieldCode = PyLockCipher.encryptToStealthA9xScript(
              sourceText = current.sourceContent,
              originalFileName = baseName,
              passwordOverride = "",
              validityDays = safeValidityDays,
            )
            val rt = PyLockCipher.tryUnlockStealthA9xScript(
              scriptText = shieldCode,
              passwordOverride = "",
            )
            check(
              rt is PyLockCipher.A9xUnlockResult.Success &&
                String(rt.data.rawBytes, Charsets.UTF_8) == current.sourceContent,
            ) {
              "Self-verification failed after locking."
            }
            shieldCode
          }
        }
        result.onSuccess { protectedCode ->
          val bytes = protectedCode.toByteArray(Charsets.UTF_8)
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              encryptedCode = protectedCode,
              outputBytes = bytes,
              isBinaryOutput = false,
              outputMimeType = "text/x-python",
              outputFileName = outName,
              error = null,
              success = "Locked '$outName' (${bytes.size} B · $validityLabel · App-Only Stealth + Self-Delete)!",
            )
          }
          adminNoticeFlow.value = "Locked $outName (App-Only Stealth · $validityLabel) & verified!"
        }.onFailure { err ->
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              error = err.localizedMessage ?: "Failed to lock .py script.",
              success = null,
            )
          }
        }
        return@launch
      }

      val rawInput = if (usePyLockFormat) {
        current.sourceContent.toByteArray(Charsets.UTF_8)
      } else if (current.sourceRawBytes.isNotEmpty()) {
        current.sourceRawBytes
      } else {
        current.sourceContent.toByteArray(Charsets.UTF_8)
      }

      if (useOpaqueA9xbd) {
        val outName = when {
          keepExactName -> baseName
          baseName.endsWith(".py", ignoreCase = true) -> "${baseName.dropLast(3)}.a9xbd"
          baseName.endsWith(".a9xbd", ignoreCase = true) -> baseName
          else -> "$baseName.a9xbd"
        }
        val result = withContext(Dispatchers.Default) {
          runCatching {
            val masterKey = com.example.python.RuntimeVault.resolveAppExclusiveMasterKey(app)
              ?: error("Native shield key unavailable — build/tamper integrity failed.")
            try {
              val lockedBytes = PyLockCipher.encryptA9xbdBytes(
                rawBytes = rawInput,
                originalFileName = baseName,
                masterKey32 = masterKey,
              )
              val roundTrip = PyLockCipher.tryUnlockA9xbdBytes(lockedBytes, masterKey)
              check(roundTrip != null && roundTrip.rawBytes.contentEquals(rawInput)) {
                "Self-verification failed after .a9xbd cloaking."
              }
              lockedBytes
            } finally {
              masterKey.fill(0)
            }
          }
        }
        result.onSuccess { lockedBytes ->
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              encryptedCode = "",
              outputBytes = lockedBytes,
              isBinaryOutput = true,
              outputMimeType = "application/octet-stream",
              outputFileName = outName,
              error = null,
              success = "Cloaked '$outName' (${lockedBytes.size} B · .a9xbd Zero-Clue App-Only)!",
            )
          }
          adminNoticeFlow.value = "Cloaked $outName (.a9xbd App-Only) & verified!"
        }.onFailure { err ->
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              error = err.localizedMessage ?: "Failed to cloak file into .a9xbd.",
              success = null,
            )
          }
        }
        return@launch
      }

      val outName = when {
        keepExactName -> baseName
        baseName.endsWith(".py", ignoreCase = true) -> "${baseName.dropLast(3)}.A9X"
        baseName.endsWith(".A9X", ignoreCase = true) -> baseName
        else -> "$baseName.A9X"
      }
      val result = withContext(Dispatchers.Default) {
        runCatching {
          val masterKey = com.example.python.RuntimeVault.resolveAppExclusiveMasterKey(app)
            ?: error("Native shield key unavailable — build/tamper integrity failed.")
          try {
            val lockedBytes = PyLockCipher.encryptA9xV12Bytes(
              rawBytes = rawInput,
              originalFileName = baseName,
              masterKey32 = masterKey,
              validityDays = safeValidityDays,
            )
            val roundTrip = PyLockCipher.tryUnlockA9xBytes(lockedBytes, masterKey)
            check(roundTrip != null && roundTrip.rawBytes.contentEquals(rawInput)) {
              "Self-verification failed after .A9X V12 cloaking."
            }
            lockedBytes
          } finally {
            masterKey.fill(0)
          }
        }
      }
      result.onSuccess { lockedBytes ->
        pyLockToolFlow.update {
          it.copy(
            isProcessing = false,
            encryptedCode = "",
            outputBytes = lockedBytes,
            isBinaryOutput = true,
            outputMimeType = "application/octet-stream",
            outputFileName = outName,
            error = null,
            success = "Cloaked '$outName' (${lockedBytes.size} B · .A9X V12 App-Only · $validityLabel)!",
          )
        }
        adminNoticeFlow.value = "Cloaked $outName (.A9X V12 · $validityLabel) & verified!"
      }.onFailure { err ->
        pyLockToolFlow.update {
          it.copy(
            isProcessing = false,
            error = err.localizedMessage ?: "Failed to cloak file into .A9X V12.",
            success = null,
          )
        }
      }
      return@launch

    }
  }

  fun unlockSelectedLockedFile(
    mode: PyLockPasswordMode,
    customPassword: String,
  ) {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (!vipStateFlow.value.isAdmin) return
    val current = pyLockToolFlow.value
    if (!current.isAlreadyLockedFile) {
      pyLockToolFlow.update { it.copy(error = "Upload an .A9X, .a9xbd, PYLOCK01, ARLOCK01, or ARAPP501 locked file first.") }
      return
    }
    val isStealthA9x = current.detectedLockFormat.startsWith("APP_PY_SHIELD")
    val isA9x = current.detectedLockFormat.startsWith("A9X (")
    val isA9xbd = current.detectedLockFormat.startsWith("A9XBD")
    val isAppExclusive = isStealthA9x || isA9x || isA9xbd || current.detectedLockFormat.startsWith("ARAPP501")
    if (!isAppExclusive) {
      val (password, hint) = resolveSelectedLockPassword(mode, customPassword)
      if (password == null) {
        pyLockToolFlow.update { it.copy(error = hint, success = null) }
        return
      }
    }
    if (current.isProcessing) return
    pyLockToolFlow.update { it.copy(isProcessing = true, error = null, success = null) }

    viewModelScope.launch {
      if (isStealthA9x) {
        val res = withContext(Dispatchers.Default) {
          PyLockCipher.tryUnlockStealthA9xScript(current.sourceContent, "")
        }
        when (res) {
          is PyLockCipher.A9xUnlockResult.Success -> {
            val outName = res.data.originalFileName.ifBlank {
              current.sourceFileName.removePrefix("protected_").ifBlank { "unlocked.py" }
            }
            val unlockedText = String(res.data.rawBytes, Charsets.UTF_8)
            val validityText = if (res.validityDays > 0) "${res.validityDays}d validity" else "Lifetime"
            pyLockToolFlow.update {
              it.copy(
                isProcessing = false,
                encryptedCode = unlockedText,
                outputBytes = res.data.rawBytes,
                isBinaryOutput = false,
                outputMimeType = "text/x-python",
                outputFileName = outName,
                error = null,
                success = "Unlocked '$outName' (${res.data.rawBytes.size} B · verified · $validityText)!",
              )
            }
            adminNoticeFlow.value = "Unlocked $outName!"
          }
          is PyLockCipher.A9xUnlockResult.Expired -> {
            pyLockToolFlow.update {
              it.copy(
                isProcessing = false,
                error = "Session Failed — this file's ${res.validityDays}-day validity has expired.",
                success = null,
              )
            }
          }
          PyLockCipher.A9xUnlockResult.Invalid -> {
            pyLockToolFlow.update {
              it.copy(
                isProcessing = false,
                error = "Unlock failed — verification mismatch or tampered container.",
                success = null,
              )
            }
          }
        }
        return@launch
      }
      if (isAppExclusive) {
        var expiredValidityDays: Int? = null
        var a9xValidityDays = 0
        val decrypted = withContext(Dispatchers.Default) {
          val masterKey = com.example.python.RuntimeVault.resolveAppExclusiveMasterKey(app)
            ?: return@withContext null
          try {
            if (isA9x) {
              val res = PyLockCipher.tryUnlockA9xResult(current.sourceRawBytes, masterKey)
              when (res) {
                is PyLockCipher.A9xUnlockResult.Success -> {
                  a9xValidityDays = res.validityDays
                  res.data
                }
                is PyLockCipher.A9xUnlockResult.Expired -> {
                  expiredValidityDays = res.validityDays
                  null
                }
                PyLockCipher.A9xUnlockResult.Invalid -> null
              }
            } else if (isA9xbd) {
              PyLockCipher.tryUnlockA9xbdBytes(current.sourceRawBytes, masterKey)
            } else if (current.isPythonFile && current.sourceContent.isNotEmpty()) {
              PyLockCipher.tryUnlockAppExclusivePyScript(current.sourceContent, masterKey)
            } else {
              PyLockCipher.tryUnlockAppExclusiveBytes(current.sourceRawBytes, masterKey)
            }
          } finally {
            masterKey.fill(0)
          }
        }
        if (decrypted != null) {
          val fallbackName = when {
            isA9x -> current.sourceFileName.removeSuffix(".A9X").removeSuffix(".a9x").ifBlank { "unlocked_file.bin" }
            isA9xbd -> current.sourceFileName.removeSuffix(".a9xbd").ifBlank { "unlocked_file.bin" }
            else -> current.sourceFileName.removeSuffix(".arapp").removePrefix("protected_").ifBlank { "unlocked_file.bin" }
          }
          val outName = decrypted.originalFileName.ifBlank { fallbackName }
          val isTextOut = outName.endsWith(".py", ignoreCase = true) ||
            outName.endsWith(".txt", ignoreCase = true) ||
            outName.endsWith(".json", ignoreCase = true)
          val textPreview = if (isTextOut && decrypted.rawBytes.size <= 512_000) {
            String(decrypted.rawBytes, Charsets.UTF_8)
          } else {
            ""
          }
          val validityNote = if (a9xValidityDays > 0) " · ${a9xValidityDays}d validity" else ""
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              encryptedCode = textPreview,
              outputBytes = decrypted.rawBytes,
              isBinaryOutput = !isTextOut,
              outputMimeType = if (outName.endsWith(".py", ignoreCase = true)) "text/x-python" else "application/octet-stream",
              outputFileName = outName,
              error = null,
              success = "Unlocked '$outName' (${decrypted.rawBytes.size} B · Native .so verified$validityNote)!",
            )
          }
          adminNoticeFlow.value = "Unlocked $outName!"
        } else {
          val errText = if (expiredValidityDays != null) {
            "Session Failed — this .A9X file's ${expiredValidityDays}-day validity has expired."
          } else {
            "Failed to unlock container (native app key mismatch or tampered file)."
          }
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              error = errText,
              success = null,
            )
          }
        }
        return@launch
      }

      val password = resolveSelectedLockPassword(mode, customPassword).first!!
      if (current.detectedLockFormat.startsWith("PYLOCK01")) {
        val unlockedText = withContext(Dispatchers.Default) {
          PyLockCipher.tryUnlockLoader(current.sourceContent, password)
        }
        if (unlockedText != null) {
          val outName = current.sourceFileName
            .removePrefix("protected_")
            .ifBlank { "unlocked_script.py" }
          val bytes = unlockedText.toByteArray(Charsets.UTF_8)
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              encryptedCode = unlockedText,
              outputBytes = bytes,
              isBinaryOutput = false,
              outputMimeType = "text/x-python",
              outputFileName = outName,
              error = null,
              success = "Unlocked '$outName' (${bytes.size} B) with matching password!",
            )
          }
          adminNoticeFlow.value = "Unlocked $outName successfully!"
        } else {
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              error = "Wrong password! PYLOCK01 decryption failed.",
              success = null,
            )
          }
        }
      } else {
        val decrypted = withContext(Dispatchers.Default) {
          PyLockCipher.tryUnlockAnyFileBytes(current.sourceRawBytes, password)
        }
        if (decrypted != null) {
          val outName = decrypted.originalFileName.ifBlank {
            current.sourceFileName.removeSuffix(".arlock").ifBlank { "unlocked_file.bin" }
          }
          val isTextOut = outName.endsWith(".py", ignoreCase = true) ||
            outName.endsWith(".txt", ignoreCase = true) ||
            outName.endsWith(".json", ignoreCase = true)
          val textPreview = if (isTextOut && decrypted.rawBytes.size <= 512_000) {
            String(decrypted.rawBytes, Charsets.UTF_8)
          } else {
            ""
          }
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              encryptedCode = textPreview,
              outputBytes = decrypted.rawBytes,
              isBinaryOutput = !isTextOut,
              outputMimeType = if (outName.endsWith(".py", ignoreCase = true)) "text/x-python" else "application/octet-stream",
              outputFileName = outName,
              error = null,
              success = "Unlocked '$outName' (${decrypted.rawBytes.size} B · AES-256-GCM tag verified)!",
            )
          }
          adminNoticeFlow.value = "Unlocked $outName successfully!"
        } else {
          pyLockToolFlow.update {
            it.copy(
              isProcessing = false,
              error = "Wrong password or tampered ARLOCK01 container!",
              success = null,
            )
          }
        }
      }
    }
  }

  fun clearPyLockMessages() {
    pyLockToolFlow.update { it.copy(error = null, success = null) }
  }

  fun clearPyLockTool() {
    pyLockToolFlow.value = PyLockToolState()
  }

  fun pinCurrentApkSignature() {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (!vipStateFlow.value.isAdmin) return
    val sha = currentSigningCertSha256.trim().lowercase()
    if (sha.length != 64) {
      adminNoticeFlow.value = "Cannot lock signature: invalid signing certificate fingerprint."
      return
    }
    adminNoticeFlow.value = null
    viewModelScope.launch {
      val existing = globalConfigFlow.value.pinnedCertHashes
      val merged = listOf(existing, sha)
        .filter { it.isNotBlank() }
        .joinToString(",")
      repo.updatePinnedCertHashes(merged, globalConfigFlow.value).onSuccess { updated ->
        globalConfigFlow.value = updated
        adminNoticeFlow.value = "APK signature lock enabled (${sha.take(12).uppercase()}...)."
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to pin APK signature."
      }
    }
  }

  fun clearPinnedApkSignatures() {
    if (!vipStateFlow.value.isAdmin) return
    adminNoticeFlow.value = null
    viewModelScope.launch {
      repo.updatePinnedCertHashes("", globalConfigFlow.value).onSuccess { updated ->
        globalConfigFlow.value = updated
        adminNoticeFlow.value = "APK signature lock disabled (open mode for dev/testing builds)."
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to clear pinned signatures."
      }
    }
  }

  fun dismissAuthCancelledDialog() {
    showAuthCancelledDialogFlow.value = false
  }

  fun dismissNonAdminDialog() {
    nonAdminDeniedEmailFlow.value = null
  }

  fun dismissAdminAuthError() {
    adminAuthErrorFlow.value = null
  }

  fun openAdminDialog() {
    if (!IntegrityGuard.verifyOrExit(app)) return
    if (vipStateFlow.value.isAdmin) {
      if (vercelAdminSecretsFlow.value.hmacSecret.isBlank() || vercelAdminSecretsFlow.value.endpointUrl.isBlank()) {
        val effUrl = repo.resolveEffectiveVercelEndpoint(globalConfigFlow.value)
        val builtin = repo.resolveBuiltinGatewayCredentials()
        if (builtin != null) {
          vercelAdminSecretsFlow.value = builtin.copy(
            endpointUrl = effUrl,
            certPinsCsv = globalConfigFlow.value.vercelCertPins,
            usingBuiltinPassport = true,
          )
        }
      }
      showAdminDialogFlow.value = true
      refreshAdminDashboardData(showNotice = false)
    } else {
      onHeaderLoginClicked()
    }
  }

  fun closeAdminDialog() {
    showAdminDialogFlow.value = false
    adminNoticeFlow.value = null
    clearAdminPasswordChangeMessages()
  }

  fun signOutAdmin() {
    showAdminDialogFlow.value = false
    clearAdminLists()
    clearAdminPasswordChangeMessages()
    vipStateFlow.update { it.copy(isAdmin = false, isGoogleAdmin = false, adminEmail = "") }
    repo.clearAdminVercelDraft()
    viewModelScope.launch {
      repo.signOutOnlineAdminSession()
    }
  }

  fun clearVipError() {
    vipErrorFlow.value = null
  }

  fun clearAdminNotice() {
    adminNoticeFlow.value = null
  }

  fun activateVipKey(rawKey: String, onSuccessCloseDialog: () -> Unit = {}) {
    if (!IntegrityGuard.verifyOrExit(app)) return
    val clean = rawKey.trim()
    if (clean.isEmpty()) return
    vipErrorFlow.value = null
    vipStateFlow.update { it.copy(isVerifying = true) }
    viewModelScope.launch {
      val result = repo.activateVipKey(
        rawKey = clean,
        deviceId = deviceShieldId,
        deviceName = deviceName,
        pauseNewRedemptions = globalConfigFlow.value.blockNewRedemptions,
      )
      result.onSuccess { activated ->
        repo.clearWatchdogCooldown()
        isGatewayConnectedFlow.value = activated.isAdmin
        val finalState = activated.copy(isVerifying = false)
        applyVerifiedVipState(finalState)
        val hours = ((finalState.totalDurationSeconds + 3_599L) / 3_600L).coerceAtLeast(1L)
        vipUnlockCelebrationDurationFlow.value = formatKeyDurationHours(hours)
        vipUnlockCelebrationKeyFlow.value = finalState.activeKey
        onSuccessCloseDialog()
        if (!finalState.isAdmin && repo.hasConfiguredVercelGateway()) {
          gatewayVerifyJob?.cancel()
          launchGatewayVerification(stopSessionOnFailure = false)
        } else {
          viewModelScope.launch {
            repo.registerUserCheckInIfNeeded(
              deviceId = deviceShieldId,
              deviceName = deviceName,
              appVersion = BuildConfig.VERSION_NAME,
              vipActive = true,
              vipKeyId = finalState.activeKey,
              forceVercel = true,
            )
            val syncedCfg = repo.loadCachedGlobalConfig()
            if (syncedCfg != globalConfigFlow.value) {
              globalConfigFlow.value = syncedCfg
            }
          }
        }
      }.onFailure { err ->
        vipStateFlow.update { it.copy(isVerifying = false) }
        vipErrorFlow.value = when (err) {
          is VipActivationFailure -> err.message
          else -> err.localizedMessage ?: "Failed to verify VIP key. Please check connection."
        }
      }
    }
  }

  fun adminCreateKey(
    customKey: String,
    keyPrefix: String,
    totalHours: Int,
    maxUsers: Int,
    note: String,
  ) {
    adminNoticeFlow.value = null
    viewModelScope.launch {
      val res = repo.createAdminVipKey(
        customKey = customKey,
        keyPrefix = keyPrefix,
        durationHours = totalHours,
        maxUsers = maxUsers,
        note = note,
      )
      res.onSuccess { createdKey ->
        val label = formatKeyDurationHours(totalHours.toLong())
        adminNoticeFlow.value = "Created $label · $maxUsers users: $createdKey"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to create key"
      }
    }
  }

  fun adminBulkCreateKeys(
    count: Int,
    keyPrefix: String,
    totalHours: Int,
    maxUsers: Int,
    note: String,
  ) {
    adminNoticeFlow.value = null
    viewModelScope.launch {
      val res = repo.bulkCreateAdminVipKeys(
        count = count,
        keyPrefix = keyPrefix,
        durationHours = totalHours,
        maxUsers = maxUsers,
        note = note,
      )
      res.onSuccess { createdKeys ->
        val joined = createdKeys.joinToString("\n")
        val cm = app.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        cm?.setPrimaryClip(ClipData.newPlainText("VIP Keys", joined))
        val label = formatKeyDurationHours(totalHours.toLong())
        adminNoticeFlow.value = "Created & copied ${createdKeys.size} keys ($label · $maxUsers users)"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Bulk generation failed"
      }
    }
  }

  fun adminRefreshKeys() {
    refreshAdminDashboardData(showNotice = true)
  }

  fun adminToggleKey(keyId: String, active: Boolean) {
    viewModelScope.launch {
      repo.setAdminKeyActive(keyId, active).onSuccess {
        adminNoticeFlow.value = if (active) "Enabled $keyId" else "Disabled $keyId"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to update key"
      }
    }
  }

  fun adminDeleteKey(keyId: String) {
    viewModelScope.launch {
      repo.deleteAdminKey(keyId).onSuccess {
        adminNoticeFlow.value = "Deleted key $keyId"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to delete key"
      }
    }
  }

  fun adminExtendKeyHours(keyId: String, extraHours: Int) {
    viewModelScope.launch {
      repo.extendAdminVipKeyHours(keyId, extraHours).onSuccess { nextHours ->
        adminNoticeFlow.value = "Extended $keyId -> ${formatKeyDurationHours(nextHours)}"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to extend key"
      }
    }
  }

  fun adminIncreaseKeySlots(keyId: String, extraSlots: Int) {
    viewModelScope.launch {
      repo.increaseAdminKeySlots(keyId, extraSlots).onSuccess { nextMax ->
        adminNoticeFlow.value = "Expanded $keyId limit -> $nextMax users"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to increase slots"
      }
    }
  }

  fun adminRevokeVipKey(keyId: String) {
    viewModelScope.launch {
      repo.adminRevokeVipKey(keyId).onSuccess {
        adminNoticeFlow.value = "Disabled VIP key $keyId"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to revoke key"
      }
    }
  }

  fun showAdminNotice(message: String) {
    adminNoticeFlow.value = message
  }

  fun adminPublishVipFreePost(
    enabled: Boolean,
    title: String,
    content: String,
    linkUrl: String,
  ) {
    adminNoticeFlow.value = null
    viewModelScope.launch {
      repo.publishVipFreePost(
        enabled = enabled,
        title = title,
        content = content,
        linkUrl = linkUrl,
      ).onSuccess {
        vipFreePostFlow.value = repo.loadCachedVipFreePost()
        adminNoticeFlow.value = if (enabled) {
          "Free VIP post published via Vercel!"
        } else {
          "Free VIP post hidden."
        }
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to update VIP post"
      }
    }
  }

  fun adminBlockDevice(targetDeviceId: String, targetDeviceName: String, reason: String = "Blocked by Admin") {
    viewModelScope.launch {
      repo.adminBlockDevice(
        targetDeviceId = targetDeviceId,
        targetDeviceName = targetDeviceName,
        reason = reason.trim().ifBlank { "Blocked by Admin" },
      ).onSuccess {
        adminNoticeFlow.value = "Blocked device: $targetDeviceName"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to block device"
      }
    }
  }

  fun adminUnblockDevice(targetDeviceId: String, targetDeviceName: String) {
    viewModelScope.launch {
      repo.adminUnblockDevice(targetDeviceId).onSuccess {
        adminNoticeFlow.value = "Unblocked device: $targetDeviceName"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to unblock device"
      }
    }
  }

  fun adminUnlockLockout(targetDeviceId: String, targetDeviceName: String) {
    viewModelScope.launch {
      repo.unlockAdminLockout(targetDeviceId, targetDeviceName).onSuccess {
        val label = targetDeviceName.ifBlank { targetDeviceId.take(10) }
        if (targetDeviceId == deviceShieldId) {
          adminLockoutStatusFlow.value = AdminLockoutStatus()
        }
        adminNoticeFlow.value = "Unlocked Admin Panel access for $label"
        refreshAdminDashboardData(showNotice = false)
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to unlock device lockout"
      }
    }
  }

  fun adminUpdateGlobalConfig(config: GlobalAppConfigRecord) {
    adminNoticeFlow.value = null
    viewModelScope.launch {
      repo.updateGlobalAppConfig(config).onSuccess {
        val updated = repo.loadCachedGlobalConfig()
        globalConfigFlow.value = updated
        applyTerminalBufferConfig(updated)
        adminNoticeFlow.value = "All server & UI settings saved!"
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to update configuration"
      }
    }
  }

  fun adminResetGlobalConfig() {
    adminNoticeFlow.value = null
    viewModelScope.launch {
      repo.resetGlobalAppConfigToDefaults().onSuccess {
        val updated = repo.loadCachedGlobalConfig()
        globalConfigFlow.value = updated
        applyTerminalBufferConfig(updated)
        adminNoticeFlow.value = "App customization reset to factory defaults!"
      }.onFailure { err ->
        adminNoticeFlow.value = err.localizedMessage ?: "Failed to reset defaults"
      }
    }
  }

  fun refreshOverlayPermission() {
    overlayPermissionFlow.value = Settings.canDrawOverlays(app)
  }

  fun onCommandInputChange(value: String) {
    commandInputFlow.value = value
  }

  private fun isRunnerSessionCurrentlyActive(): Boolean {
    val status = PythonRuntimeManager.runnerStatus.value
    return PythonRuntimeManager.isSessionActive() ||
      status == RunnerStatus.RUNNING ||
      status == RunnerStatus.INSTALLING
  }

  private fun launchGatewayVerification(
    stopSessionOnFailure: Boolean,
    forceBypassCooldown: Boolean = false,
  ) {
    val vip = vipStateFlow.value
    val isVip = vip.vipActive
    if (vip.isAdmin) {
      refreshAdminGatewayLiveStatus()
      return
    }
    if (!forceBypassCooldown && repo.isWatchdogCooldownActive(isVip) && isGatewayConnectedFlow.value) {
      isGatewayConnectedFlow.value = true
      return
    }
    if (gatewayVerifyJob?.isActive == true) return
    val activeKey = vip.activeKey
    gatewayVerifyJob = viewModelScope.launch {
      val retryWindowStartMs = SystemClock.elapsedRealtime()
      val retryWindowMs = 60_000L
      val retryIntervalMs = 3_000L

      while (isActive) {
        if (!forceBypassCooldown && repo.isWatchdogCooldownActive(isVip) && isGatewayConnectedFlow.value) {
          isGatewayConnectedFlow.value = true
          return@launch
        }
        when (
          val outcome = repo.verifyPostStartWatchdog(
            isVip = isVip,
            activeKey = activeKey,
            deviceId = deviceShieldId,
            deviceName = deviceName,
            forceConfigRefresh = false,
          )
        ) {
          is PostStartWatchdogResult.VerifiedOk -> {
            repo.markWatchdogPassed(isVip)
            isGatewayConnectedFlow.value = true
            val syncedCfg = repo.loadCachedGlobalConfig()
            if (syncedCfg != globalConfigFlow.value) {
              globalConfigFlow.value = syncedCfg
              applyTerminalBufferConfig(syncedCfg)
            }
            val syncedPost = repo.loadCachedVipFreePost()
            if (syncedPost != vipFreePostFlow.value) {
              vipFreePostFlow.value = syncedPost
            }
            return@launch
          }
          is PostStartWatchdogResult.DeviceBlocked -> {
            repo.clearWatchdogCooldown()
            isGatewayConnectedFlow.value = false
            if (isVip) revokeLocalVipState()
            vipStateFlow.update { it.copy(isBlocked = true, blockReason = outcome.reason) }
            if (stopSessionOnFailure || isRunnerSessionCurrentlyActive()) {
              PythonRuntimeManager.stopSessionDueToWatchdog(app, outcome.reason)
            }
            if (outcome.tamperBan) {
              IntegrityGuard.triggerServerBanLock(app, outcome.reason)
            }
            return@launch
          }
          is PostStartWatchdogResult.VipInvalid -> {
            repo.clearWatchdogCooldown()
            isGatewayConnectedFlow.value = false
            revokeLocalVipState()
            vipErrorFlow.value = outcome.reason
            val sessionActive = isRunnerSessionCurrentlyActive()
            if (stopSessionOnFailure || sessionActive) {
              PythonRuntimeManager.stopSessionDueToWatchdog(app, outcome.reason)
            } else {
              gatewayVerifyJob = null
              launchGatewayVerification(stopSessionOnFailure = false, forceBypassCooldown = true)
            }
            return@launch
          }
          is PostStartWatchdogResult.Unreachable -> {
            repo.clearWatchdogCooldown()
            isGatewayConnectedFlow.value = false
            val elapsedInWindow = SystemClock.elapsedRealtime() - retryWindowStartMs
            if (elapsedInWindow >= retryWindowMs) {
              if (stopSessionOnFailure || isRunnerSessionCurrentlyActive()) {
                val safeReason = outcome.reason
                  .replace("Vercel", "Gateway", ignoreCase = true)
                  .ifBlank { "Internet connection required to verify session." }
                PythonRuntimeManager.stopSessionDueToWatchdog(app, safeReason)
              }
              return@launch
            }
            delay(retryIntervalMs)
          }
        }
      }
    }
  }

  private fun schedulePostStartWatchdog() {
    postStartWatchdogJob?.cancel()
    val vip = vipStateFlow.value
    val isVip = vip.vipActive
    if (vip.isAdmin) {
      refreshAdminGatewayLiveStatus()
      return
    }
    if (repo.isWatchdogCooldownActive(isVip) && isGatewayConnectedFlow.value) {
      isGatewayConnectedFlow.value = true
      return
    }
    val activeKey = vip.activeKey
    postStartWatchdogJob = viewModelScope.launch {
      delay(3_000L)
      if (!isRunnerSessionCurrentlyActive()) {
        return@launch
      }
      gatewayVerifyJob?.takeIf { it.isActive }?.join()
      if (!isRunnerSessionCurrentlyActive()) {
        return@launch
      }
      if (repo.isWatchdogCooldownActive(isVip)) {
        isGatewayConnectedFlow.value = true
        return@launch
      }
      val retryWindowStartMs = SystemClock.elapsedRealtime()
      val retryWindowMs = 60_000L
      val retryIntervalMs = 3_000L

      while (isActive) {
        if (!isRunnerSessionCurrentlyActive()) {
          return@launch
        }
        if (repo.isWatchdogCooldownActive(isVip)) {
          isGatewayConnectedFlow.value = true
          return@launch
        }
        when (
          val outcome = repo.verifyPostStartWatchdog(
            isVip = isVip,
            activeKey = activeKey,
            deviceId = deviceShieldId,
            deviceName = deviceName,
            forceConfigRefresh = false,
          )
        ) {
          is PostStartWatchdogResult.VerifiedOk -> {
            repo.markWatchdogPassed(isVip)
            isGatewayConnectedFlow.value = true
            val syncedCfg = repo.loadCachedGlobalConfig()
            if (syncedCfg != globalConfigFlow.value) {
              globalConfigFlow.value = syncedCfg
              applyTerminalBufferConfig(syncedCfg)
            }
            val syncedPost = repo.loadCachedVipFreePost()
            if (syncedPost != vipFreePostFlow.value) {
              vipFreePostFlow.value = syncedPost
            }
            return@launch
          }
          is PostStartWatchdogResult.DeviceBlocked -> {
            repo.clearWatchdogCooldown()
            isGatewayConnectedFlow.value = false
            if (isVip) revokeLocalVipState()
            vipStateFlow.update { it.copy(isBlocked = true, blockReason = outcome.reason) }
            PythonRuntimeManager.stopSessionDueToWatchdog(app, outcome.reason)
            if (outcome.tamperBan) {
              IntegrityGuard.triggerServerBanLock(app, outcome.reason)
            }
            return@launch
          }
          is PostStartWatchdogResult.VipInvalid -> {
            repo.clearWatchdogCooldown()
            isGatewayConnectedFlow.value = false
            revokeLocalVipState()
            vipErrorFlow.value = outcome.reason
            PythonRuntimeManager.stopSessionDueToWatchdog(app, outcome.reason)
            return@launch
          }
          is PostStartWatchdogResult.Unreachable -> {
            isGatewayConnectedFlow.value = false
            val elapsedInWindow = SystemClock.elapsedRealtime() - retryWindowStartMs
            if (elapsedInWindow >= retryWindowMs) {
              val safeReason = outcome.reason
                .replace("Vercel", "Gateway", ignoreCase = true)
                .ifBlank { "Internet connection required to verify session." }
              PythonRuntimeManager.stopSessionDueToWatchdog(app, safeReason)
              return@launch
            }
            delay(retryIntervalMs)
          }
        }
      }
    }
  }

  fun startSession() {
    if (!IntegrityGuard.verifyOrExit(app)) return
    val cfg = globalConfigFlow.value
    val vip = vipStateFlow.value
    if (vip.isBlocked && !vip.isAdmin) {
      return
    }
    if (vip.vipActive && !vip.isAdmin) {
      val diskGrant = LocalVipVaultStore(app).loadValidVipGrant(deviceShieldId)
      if (diskGrant == null || diskGrant.keyId != vip.activeKey || !PythonRuntimeManager.isVipLaunchPermitted()) {
        revokeLocalVipState()
        val banReason = "VIP entitlement bypass or memory tamper detected."
        VipAndPresenceRepository.reportTamperBanAsync(app, banReason)
        IntegrityGuard.triggerPermanentCrackBlock(app, banReason)
        return
      }
      if (vip.remainingSeconds > LocalVipVaultStore.MAX_VIP_HOURS * 3600L + 120L) {
        revokeLocalVipState()
        val banReason = "VIP session exceeded 30-day (720h) maximum limit."
        VipAndPresenceRepository.reportTamperBanAsync(app, banReason)
        IntegrityGuard.triggerServerBanLock(app, banReason)
        return
      }
    }
    if (cfg.maintenanceMode && !vip.isAdmin) {
      return
    }
    if (cfg.vipOnlyLaunch && !vip.vipActive && !vip.isAdmin) {
      vipErrorFlow.value = app.getString(R.string.vip_only_required)
      return
    }
    PythonRuntimeManager.startPythonSession(app)
    schedulePostStartWatchdog()
  }

  fun stopSession() {
    postStartWatchdogJob?.cancel()
    PythonRuntimeManager.stopPythonSession(app, keepOverlayIfShowing = true)
  }

  fun restartSession() {
    if (!IntegrityGuard.verifyOrExit(app)) return
    val cfg = globalConfigFlow.value
    val vip = vipStateFlow.value
    if (vip.isBlocked && !vip.isAdmin) {
      return
    }
    if (vip.vipActive && !vip.isAdmin) {
      val diskGrant = LocalVipVaultStore(app).loadValidVipGrant(deviceShieldId)
      if (diskGrant == null || diskGrant.keyId != vip.activeKey || !PythonRuntimeManager.isVipLaunchPermitted()) {
        revokeLocalVipState()
        val banReason = "VIP entitlement bypass or memory tamper detected."
        VipAndPresenceRepository.reportTamperBanAsync(app, banReason)
        IntegrityGuard.triggerPermanentCrackBlock(app, banReason)
        return
      }
      if (vip.remainingSeconds > LocalVipVaultStore.MAX_VIP_HOURS * 3600L + 120L) {
        revokeLocalVipState()
        val banReason = "VIP session exceeded 30-day (720h) maximum limit."
        VipAndPresenceRepository.reportTamperBanAsync(app, banReason)
        IntegrityGuard.triggerServerBanLock(app, banReason)
        return
      }
    }
    if (cfg.maintenanceMode && !vip.isAdmin) {
      return
    }
    if (cfg.vipOnlyLaunch && !vip.vipActive && !vip.isAdmin) {
      vipErrorFlow.value = app.getString(R.string.vip_only_required)
      return
    }
    if (cfg.autoClearOnRestart) {
      PythonRuntimeManager.clearTerminal()
    }
    PythonRuntimeManager.restartPythonSession(app)
    schedulePostStartWatchdog()
  }

  fun deleteAccounts() {
    PythonRuntimeManager.deleteAccountsFile(app)
  }

  fun saveFourAccountsToTxt(pairs: List<Pair<String, String>>): Boolean {
    return PythonRuntimeManager.saveAccountsTxt(app, pairs)
  }

  fun clearConsole() {
    PythonRuntimeManager.clearTerminal()
  }

  fun sendQuickInput(input: String) {
    val cfg = globalConfigFlow.value
    val vip = vipStateFlow.value
    if ((vip.isBlocked || cfg.terminalInputLocked) && !vip.isAdmin) return
    PythonRuntimeManager.sendCommand(app, input)
  }

  fun dismissUpdatePrompt() {
    if (PythonRuntimeManager.updateTelegramUrl.value != null) {
      PythonRuntimeManager.dismissUpdatePrompt()
    }
    if (globalConfigFlow.value.allowDismissUpdate || vipStateFlow.value.isAdmin) {
      val srvUrl = globalConfigFlow.value.forceUpdateUrl
      if (srvUrl.isNotBlank()) {
        dismissedServerUpdateUrlFlow.value = srvUrl
      }
    }
  }

  fun toggleFloatingOverlay() {
    if (!globalConfigFlow.value.allowFloatingWindow && !vipStateFlow.value.isAdmin) return
    if (!Settings.canDrawOverlays(app)) return
    if (PythonRuntimeManager.isOverlayVisible.value) {
      PythonRuntimeManager.hideFloatingOverlay(app)
    } else {
      PythonRuntimeManager.showFloatingOverlay(app)
    }
  }

  fun onAppMovedToBackground() {
    if (!globalConfigFlow.value.allowFloatingWindow && !vipStateFlow.value.isAdmin) return
    if (
      Settings.canDrawOverlays(app) &&
      PythonRuntimeManager.floatingModeEnabled.value &&
      (PythonRuntimeManager.isSessionActive() || PythonRuntimeManager.isBackgroundActive.value) &&
      !PythonRuntimeManager.isOverlayVisible.value
    ) {
      PythonRuntimeManager.showFloatingOverlay(app)
    }
  }

  fun sendCurrentCommand() {
    val cfg = globalConfigFlow.value
    val vip = vipStateFlow.value
    if ((vip.isBlocked || cfg.terminalInputLocked) && !vip.isAdmin) return
    val current = commandInputFlow.value
    val running = uiState.value.isRunningOrInstalling
    if (!running && current.isBlank()) return
    commandInputFlow.value = ""
    PythonRuntimeManager.sendCommand(app, current)
  }

  private data class BaseRunnerSnapshot(
    val runnerStatus: RunnerStatus,
    val statusDetail: String,
    val terminalLines: List<TerminalLine>,
    val isBackgroundActive: Boolean,
    val isOverlayVisible: Boolean,
  )

  private data class PackageBootstrapSnapshot(
    val status: PackageInstallStatus,
    val progressText: String,
    val progressFraction: Float,
    val errorDetail: String,
  )

  private data class VipPortalUiSnapshot(
    val vipState: VipAccessState,
    val vipErrorMessage: String?,
    val isVipSyncing: Boolean,
    val celebrationKey: String?,
    val celebrationDuration: String,
  )

  private data class AdminConfigSnapshot(
    val globalConfig: GlobalAppConfigRecord,
    val vipFreePost: VipFreePostRecord,
    val adminBlockedDevices: List<BlockedDeviceRecord>,
    val adminLockouts: List<AdminLockoutRecord>,
    val isAdminPasswordChanging: Boolean,
    val adminPasswordChangeError: String?,
    val adminPasswordChangeSuccess: String?,
    val isAdminSyncing: Boolean,
  )

  private data class AdminAuthUiSnapshot(
    val isAdminAuthInProgress: Boolean,
    val showAdminLoginDialog: Boolean,
    val showAdminDialog: Boolean,
    val showAuthCancelledDialog: Boolean,
    val authCancelledDiagnostic: String?,
    val nonAdminDeniedEmail: String?,
    val adminAuthError: String?,
    val adminOnlineLoginError: String?,
    val adminLockoutStatus: AdminLockoutStatus,
  )

  private data class VaultSecretsUiSnapshot(
    val status: AdminVaultSecretsStatus,
    val isSaving: Boolean,
    val error: String?,
    val success: String?,
  )

  private data class VercelAdminUiSnapshot(
    val tamperAlerts: List<TamperAlertRecord>,
    val secrets: VercelAdminSecrets,
    val verifyInProgress: Boolean,
    val verifyMessage: String?,
    val verifyOk: Boolean?,
  )

  private data class PanelMetaSnapshot(
    val vipPortal: VipPortalUiSnapshot,
    val adminKeys: List<VipKeyRecord>,
    val adminNotice: String?,
    val configSnapshot: AdminConfigSnapshot,
    val authUi: AdminAuthUiSnapshot,
    val adminUsers: List<AppUserRecord>,
    val usersLastSyncedMs: Long,
    val vaultUi: VaultSecretsUiSnapshot,
    val vercelUi: VercelAdminUiSnapshot,
  )
}
