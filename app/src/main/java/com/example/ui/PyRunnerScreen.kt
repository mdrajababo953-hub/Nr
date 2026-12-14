package com.example.ui

import android.Manifest
import android.app.Activity
import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraManager
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.PlatformTextStyle
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.R
import com.example.firebase.VipAndPresenceRepository
import com.example.python.IntegrityGuard
import com.example.python.PackageInstallStatus
import com.example.python.RunnerStatus
import com.example.python.TerminalLine
import com.example.ui.theme.ChampagneGold
import com.example.ui.theme.CyberViolet
import com.example.ui.theme.DeepGoldSurface
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.GlassTopSpecular
import com.example.ui.theme.GoldSpecularBorder
import com.example.ui.theme.ImperialGoldBright
import com.example.ui.theme.ImperialObsidian
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.NeonEmerald
import com.example.ui.theme.NeonMagenta
import com.example.ui.theme.ObsidianFrost
import com.example.ui.theme.ObsidianGoldGlass
import com.example.ui.theme.OnRoyalGold
import com.example.ui.theme.RoyalAmber
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.SignalAmber
import com.example.ui.theme.SignalCrimson
import com.example.ui.theme.SovereignPanelBase
import com.example.ui.theme.TerminalMonoFamily
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun PyRunnerScreen() {
  val context = LocalContext.current
  val application = context.applicationContext as Application
  val earlyLockReason by IntegrityGuard.permanentLockReason.collectAsStateWithLifecycle()
  earlyLockReason?.let { lockReason ->
    val earlyShieldId = remember(application) {
      VipAndPresenceRepository.computePersistentDeviceShieldId(application)
    }
    PermanentCrackLockScreen(
      reason = lockReason,
      deviceShieldId = earlyShieldId,
    )
    return
  }
  val viewModel: PyRunnerViewModel = viewModel(
    factory = viewModelFactory {
      initializer {
        PyRunnerViewModel(
          app = application,
          repo = VipAndPresenceRepository(context = application),
        )
      }
    },
  )

  val state by viewModel.uiState.collectAsStateWithLifecycle()
  val lifecycleOwner = LocalLifecycleOwner.current
  val imeBottomPx = WindowInsets.ime.getBottom(LocalDensity.current)

  state.permanentLockReason?.let { lockReason ->
    PermanentCrackLockScreen(
      reason = lockReason,
      deviceShieldId = state.vipState.deviceShieldId,
    )
    return
  }

  LaunchedEffect(Unit) {
    val act = context.findActivity()
    IntegrityGuard.verifyOrExitAsync(context, act)
    kotlinx.coroutines.delay(650L)
    IntegrityGuard.verifyOrExitAsync(context, act)
  }

  var lastChimedNotifSig by remember { mutableStateOf("") }
  val topNotifVisible = state.globalConfig.notifEnabled &&
    !state.isTopNotificationDismissed &&
    (state.globalConfig.notifTitle.isNotBlank() || state.globalConfig.notifMessage.isNotBlank())
  val topNotifSig = "${state.globalConfig.notifTitle.trim()}|${state.globalConfig.notifMessage.trim()}|${state.globalConfig.notifAccent.trim()}"
  LaunchedEffect(topNotifVisible, topNotifSig, state.globalConfig.notifEnabled) {
    if (!state.globalConfig.notifEnabled) {
      lastChimedNotifSig = ""
    } else if (topNotifVisible && topNotifSig.isNotBlank() && topNotifSig != lastChimedNotifSig) {
      lastChimedNotifSig = topNotifSig
      AppSoundEngine.playNotificationChime(context)
    }
  }

  var lastChimedAnnouncement by remember { mutableStateOf("") }
  val announcementText = state.globalConfig.announcement.trim()
  LaunchedEffect(announcementText) {
    if (announcementText.isBlank()) {
      lastChimedAnnouncement = ""
    } else if (announcementText != lastChimedAnnouncement) {
      lastChimedAnnouncement = announcementText
      AppSoundEngine.playNotificationChime(context)
    }
  }

  LaunchedEffect(state.vipUnlockCelebrationKey) {
    if (!state.vipUnlockCelebrationKey.isNullOrBlank()) {
      AppSoundEngine.playNotificationChime(context)
    }
  }

  val overlaySettingsLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
      viewModel.refreshOverlayPermission()
      if (Settings.canDrawOverlays(context)) {
        viewModel.toggleFloatingOverlay()
      }
    }

  val notificationPermissionLauncher =
    rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
      viewModel.startSession()
    }

  DisposableEffect(lifecycleOwner) {
    val observer = LifecycleEventObserver { _, event ->
      when (event) {
        Lifecycle.Event.ON_RESUME -> {
          IntegrityGuard.verifyOrExitAsync(context, context.findActivity())
          viewModel.refreshOverlayPermission()
          viewModel.onAppForegrounded()
        }
        Lifecycle.Event.ON_STOP -> viewModel.onAppMovedToBackground()
        else -> Unit
      }
    }
    lifecycleOwner.lifecycle.addObserver(observer)
    onDispose {
      lifecycleOwner.lifecycle.removeObserver(observer)
    }
  }

  val startWithPermissions: () -> Unit = {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      val granted = ContextCompat.checkSelfPermission(
        context,
        Manifest.permission.POST_NOTIFICATIONS,
      ) == PackageManager.PERMISSION_GRANTED
      if (granted) {
        viewModel.startSession()
      } else {
        notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
      }
    } else {
      viewModel.startSession()
    }
  }

  val onFloatingButtonClick: () -> Unit = {
    if (Settings.canDrawOverlays(context)) {
      viewModel.toggleFloatingOverlay()
    } else {
      val intent = Intent(
        Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
        Uri.parse("package:${context.packageName}"),
      )
      overlaySettingsLauncher.launch(intent)
    }
  }

  var showVipDialog by remember { mutableStateOf(false) }
  var showGamingIntro by remember { mutableStateOf(true) }

  val openSafeExternalUrl: (String) -> Unit = { rawUrl ->
    val safeUrl = VipAndPresenceRepository.sanitizeHttpUrl(rawUrl)
    if (safeUrl.isNotEmpty()) {
      try {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(safeUrl)).apply {
          addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
      } catch (_: Exception) {
      }
    }
  }

  val infiniteTransition = rememberInfiniteTransition(label = "cyberLighting")
  val glowPhase by infiniteTransition.animateFloat(
    initialValue = 0f,
    targetValue = 1200f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 5200, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "glowPhase",
  )

  val orbBreath by infiniteTransition.animateFloat(
    initialValue = 0.08f,
    targetValue = 0.18f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 3200, easing = LinearEasing),
      repeatMode = RepeatMode.Reverse,
    ),
    label = "orbBreath",
  )

  val backdropScale by infiniteTransition.animateFloat(
    initialValue = 1.0f,
    targetValue = 1.06f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 9000, easing = FastOutSlowInEasing),
      repeatMode = RepeatMode.Reverse,
    ),
    label = "backdropScale",
  )

  val backdropShiftY by infiniteTransition.animateFloat(
    initialValue = -14f,
    targetValue = 14f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 7200, easing = FastOutSlowInEasing),
      repeatMode = RepeatMode.Reverse,
    ),
    label = "backdropShiftY",
  )

  val backdropShiftX by infiniteTransition.animateFloat(
    initialValue = -8f,
    targetValue = 8f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 10800, easing = FastOutSlowInEasing),
      repeatMode = RepeatMode.Reverse,
    ),
    label = "backdropShiftX",
  )

  val lightningCycle by infiniteTransition.animateFloat(
    initialValue = 0f,
    targetValue = 1f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 4600, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "normalLightningCycle",
  )

  val isVip = state.vipState.vipActive
  val lightingMode = state.globalConfig.lightingMode.uppercase()
  val isLightingOff = lightingMode == "OFF"
  val lightingMultiplier = when (lightingMode) {
    "OFF" -> 0f
    "SUBTLE" -> 0.45f
    "TURBO" -> 1.45f
    else -> 1.0f
  }

  val neonEdgeBrush = if (isLightingOff) {
    SolidColor(if (isVip) RoyalGold.copy(alpha = 0.55f) else ElectricCyan.copy(alpha = 0.4f))
  } else {
    Brush.linearGradient(
      colors = if (isVip) {
        listOf(
          ImperialGoldBright,
          RoyalGold,
          NeonEmerald,
          ElectricCyan,
          CyberViolet,
          NeonMagenta,
          RoyalGold,
          ImperialGoldBright,
        )
      } else {
        listOf(ElectricCyan, NeonEmerald, CyberViolet, NeonMagenta, ElectricCyan)
      },
      start = Offset(glowPhase, 0f),
      end = Offset(glowPhase + 720f, 720f),
    )
  }

  val rgbSweepBrush = remember {
    Brush.sweepGradient(
      colors = listOf(
        SignalCrimson,
        SignalAmber,
        NeonEmerald,
        ElectricCyan,
        CyberViolet,
        NeonMagenta,
        SignalCrimson,
      ),
    )
  }

  val rgbAngle by infiniteTransition.animateFloat(
    initialValue = 0f,
    targetValue = 360f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = if (lightingMode == "TURBO") 2000 else 3200, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "vipRgbAngle",
  )

  state.updateTelegramUrl?.let { updateUrl ->
    val allowDismiss = state.globalConfig.allowDismissUpdate || state.vipState.isAdmin
    PremiumUpdateDialog(
      updateUrl = updateUrl,
      customTitle = state.globalConfig.forceUpdateTitle,
      allowDismiss = allowDismiss,
      neonEdgeBrush = neonEdgeBrush,
      onOpenLink = { openSafeExternalUrl(updateUrl) },
      onDismiss = viewModel::dismissUpdatePrompt,
    )
  }

  if (showVipDialog) {
    VipAccessDialog(
      vipState = state.vipState,
      vipErrorMessage = state.vipErrorMessage,
      vipFreePost = state.vipFreePost,
      isSyncing = state.isVipSyncing,
      vipWingsEnabled = state.globalConfig.vipWingsEnabled,
      vipWelcomeNote = state.globalConfig.vipWelcomeNote,
      supportUrl = state.globalConfig.supportUrl,
      channelUrl = state.globalConfig.channelUrl,
      groupJoinEnabled = state.globalConfig.groupJoinEnabled,
      groupJoinTitle = state.globalConfig.groupJoinTitle,
      groupJoinUrl = state.globalConfig.groupJoinUrl,
      rgbSweepBrush = rgbSweepBrush,
      rgbAngle = rgbAngle,
      onClearError = viewModel::clearVipError,
      onActivateKey = { enteredKey ->
        viewModel.activateVipKey(enteredKey) {
          showVipDialog = false
        }
      },
      onSyncStatus = viewModel::refreshVipPortalStatus,
      onOpenFreePostLink = openSafeExternalUrl,
      onOpenSupportUrl = openSafeExternalUrl,
      onOpenChannelUrl = openSafeExternalUrl,
      onOpenGroupJoinUrl = openSafeExternalUrl,
      onDismiss = {
        viewModel.clearVipError()
        showVipDialog = false
      },
    )
  }

  if (state.showAdminLoginDialog && !state.vipState.isAdmin) {
    AdminLoginDialog(
      isAuthInProgress = state.isAdminAuthInProgress,
      loginError = state.adminOnlineLoginError,
      lockoutStatus = state.adminLockoutStatus,
      maxAttempts = VipAndPresenceRepository.MAX_ADMIN_LOGIN_ATTEMPTS,
      rgbSweepBrush = rgbSweepBrush,
      rgbAngle = rgbAngle,
      onClearError = viewModel::clearAdminOnlineLoginError,
      onSubmitOnlineLogin = viewModel::loginAdminWithOnlineCredentials,
      onDismiss = viewModel::dismissAdminLoginDialog,
    )
  }

  state.nonAdminDeniedEmail?.let { deniedEmail ->
    AlertDialog(
      onDismissRequest = viewModel::dismissNonAdminDialog,
      containerColor = MaterialTheme.colorScheme.surface,
      titleContentColor = SignalCrimson,
      textContentColor = MaterialTheme.colorScheme.onSurfaceVariant,
      icon = {
        Icon(
          imageVector = AppIcons.Block,
          contentDescription = null,
          tint = SignalCrimson,
          modifier = Modifier.size(30.dp),
        )
      },
      title = {
        Text(
          text = stringResource(R.string.non_admin_title),
          style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
        )
      },
      text = {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            text = stringResource(R.string.non_admin_message),
            style = MaterialTheme.typography.bodyMedium,
          )
          Surface(
            color = SignalCrimson.copy(alpha = 0.12f),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(1.dp, SignalCrimson.copy(alpha = 0.4f)),
          ) {
            Text(
              text = deniedEmail,
              fontFamily = JetBrainsMonoFamily,
              fontSize = 11.5.sp,
              color = SignalCrimson,
              modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            )
          }
        }
      },
      confirmButton = {
        Button(
          onClick = viewModel::dismissNonAdminDialog,
          colors = ButtonDefaults.buttonColors(
            containerColor = SignalCrimson,
            contentColor = Color.White,
          ),
        ) {
          Text(stringResource(R.string.non_admin_ok))
        }
      },
    )
  }

  state.adminAuthError?.let { errMsg ->
    AlertDialog(
      onDismissRequest = viewModel::dismissAdminAuthError,
      containerColor = MaterialTheme.colorScheme.surface,
      title = { Text(stringResource(R.string.admin_login_title)) },
      text = {
        Text(errMsg, style = MaterialTheme.typography.bodyMedium)
      },
      confirmButton = {
        TextButton(onClick = viewModel::dismissAdminAuthError) {
          Text(stringResource(R.string.vip_close_button))
        }
      },
    )
  }

  if (state.showAdminDialog && state.vipState.isAdmin) {
    AdminControlCenterScreen(
      vipState = state.vipState,
      adminUsers = state.adminUsers,
      usersLastSyncedMs = state.usersLastSyncedMs,
      adminKeys = state.adminKeys,
      adminBlockedDevices = state.adminBlockedDevices,
      adminLockouts = state.adminLockouts,
      adminTamperAlerts = state.adminTamperAlerts,
      globalConfig = state.globalConfig,
      vipFreePost = state.vipFreePost,
      isAdminSyncing = state.isAdminSyncing,
      adminNotice = state.adminNotice,
      isPasswordChanging = state.isAdminPasswordChanging,
      passwordChangeError = state.adminPasswordChangeError,
      passwordChangeSuccess = state.adminPasswordChangeSuccess,
      vercelAdminSecrets = state.vercelAdminSecrets,
      vercelVerifyInProgress = state.vercelVerifyInProgress,
      vercelVerifyMessage = state.vercelVerifyMessage,
      vercelVerifyOk = state.vercelVerifyOk,
      currentSigningCertSha256 = state.currentSigningCertSha256,
      pyLockState = state.pyLockToolState,
      rgbSweepBrush = rgbSweepBrush,
      onClearNotice = viewModel::clearAdminNotice,
      onClearPasswordMessages = viewModel::clearAdminPasswordChangeMessages,
      onChangeOnlinePassword = viewModel::changeAdminOnlinePassword,
      onVerifyVercelEndpoint = viewModel::verifyAndPinVercelEndpoint,
      onSaveVercelDraft = viewModel::saveVercelSetupDraft,
      onResetVercelToBuiltinPassport = viewModel::resetVercelToBuiltinPassport,
      onClearVercelVerifyMessages = viewModel::clearVercelVerifyMessages,
      onPinCurrentApkSignature = viewModel::pinCurrentApkSignature,
      onClearPinnedSignatures = viewModel::clearPinnedApkSignatures,
      onPickPyLockUri = viewModel::onScriptUriPickedForPyLock,
      onEncryptPyLockScript = viewModel::encryptSelectedScriptWithPyLock,
      onUnlockLockedFile = viewModel::unlockSelectedLockedFile,
      onDirectDownloadPyLock = viewModel::downloadLockedPyScriptToDownloads,
      onClearPyLockTool = viewModel::clearPyLockTool,
      onClearPyLockMessages = viewModel::clearPyLockMessages,
      onSignOutAdmin = viewModel::signOutAdmin,
      onRefreshKeys = viewModel::adminRefreshKeys,
      onForceSyncUsers = viewModel::adminForceSyncUsers,
      onCreateKey = viewModel::adminCreateKey,
      onBulkCreateKeys = viewModel::adminBulkCreateKeys,
      onToggleKey = viewModel::adminToggleKey,
      onExtendKeyHours = viewModel::adminExtendKeyHours,
      onIncreaseKeySlots = viewModel::adminIncreaseKeySlots,
      onDeleteKey = viewModel::adminDeleteKey,
      onRevokeVipKey = viewModel::adminRevokeVipKey,
      onShowNotice = viewModel::showAdminNotice,
      onPublishVipFreePost = viewModel::adminPublishVipFreePost,
      onBlockDevice = viewModel::adminBlockDevice,
      onUnblockDevice = viewModel::adminUnblockDevice,
      onUnlockAdminLockout = viewModel::adminUnlockLockout,
      onMarkTamperAlertRead = viewModel::markTamperAlertRead,
      onDeleteTamperAlert = viewModel::dismissTamperAlert,
      onUpdateGlobalConfig = viewModel::adminUpdateGlobalConfig,
      onResetGlobalConfig = viewModel::adminResetGlobalConfig,
      onBack = viewModel::closeAdminDialog,
    )
    return
  }

  var screenEntered by remember { mutableStateOf(false) }
  LaunchedEffect(Unit) { screenEntered = true }
  val entryAlpha by animateFloatAsState(
    targetValue = if (screenEntered) 1f else 0.78f,
    animationSpec = tween(durationMillis = 360, easing = FastOutSlowInEasing),
    label = "entryAlpha",
  )
  val entryShiftDp by animateFloatAsState(
    targetValue = if (screenEntered) 0f else 14f,
    animationSpec = tween(durationMillis = 360, easing = FastOutSlowInEasing),
    label = "entryShift",
  )

  Box(modifier = Modifier.fillMaxSize()) {
  Scaffold(
    modifier = Modifier.fillMaxSize(),
    containerColor = if (isVip) ImperialObsidian else MaterialTheme.colorScheme.background,
    contentWindowInsets = WindowInsets.safeDrawing,
  ) { innerPadding ->
    Box(
      modifier = Modifier
        .fillMaxSize()
        .background(
          Brush.verticalGradient(
            colors = if (isVip) {
              listOf(
                Color(0xFF0C0903),
                Color(0xFF060811),
                Color(0xFF0B0704),
              )
            } else {
              listOf(
                Color(0xFF050812),
                Color(0xFF060A16),
                Color(0xFF04070E),
              )
            },
          ),
        ),
    ) {
      Image(
        painter = painterResource(R.drawable.img_vip_sovereign_backdrop_1796487892392),
        contentDescription = null,
        contentScale = ContentScale.Crop,
        modifier = Modifier
          .fillMaxSize()
          .graphicsLayer {
            scaleX = backdropScale
            scaleY = backdropScale
            translationX = backdropShiftX
            translationY = backdropShiftY
          }
          .alpha(if (isVip) 0.72f else 0.58f),
      )

      // Light atmospheric veil so the animated backdrop stays softly visible while text stays sharp
      Box(
        modifier = Modifier
          .fillMaxSize()
          .background(
            Brush.verticalGradient(
              colors = listOf(
                Color(0x78050811),
                Color(0x52050810),
                Color(0x8804070E),
              ),
            ),
          ),
      )

      if (!isVip && !isLightingOff) {
        val primaryPulse = when {
          lightningCycle in 0.08f..0.15f -> (lightningCycle - 0.08f) / 0.07f
          lightningCycle in 0.15f..0.24f -> 1f - ((lightningCycle - 0.15f) / 0.09f)
          lightningCycle in 0.25f..0.29f -> ((lightningCycle - 0.25f) / 0.04f) * 0.65f
          lightningCycle in 0.29f..0.35f -> (1f - ((lightningCycle - 0.29f) / 0.06f)) * 0.65f
          else -> 0f
        }.coerceIn(0f, 1f) * lightingMultiplier.coerceIn(0.35f, 1.35f)

        val secondaryPulse = when {
          lightningCycle in 0.58f..0.64f -> (lightningCycle - 0.58f) / 0.06f
          lightningCycle in 0.64f..0.74f -> 1f - ((lightningCycle - 0.64f) / 0.10f)
          else -> 0f
        }.coerceIn(0f, 1f) * lightingMultiplier.coerceIn(0.35f, 1.35f)

        Canvas(modifier = Modifier.fillMaxSize()) {
          if (primaryPulse > 0.02f) {
            val boltAlpha = (primaryPulse * 0.42f).coerceIn(0f, 0.55f)
            drawRect(
              brush = Brush.radialGradient(
                colors = listOf(ElectricCyan.copy(alpha = boltAlpha * 0.28f), Color.Transparent),
                center = Offset(size.width * 0.78f, size.height * 0.14f),
                radius = size.minDimension * 0.75f,
              ),
            )
            val mainBolt = Path().apply {
              moveTo(size.width * 0.84f, size.height * 0.03f)
              lineTo(size.width * 0.72f, size.height * 0.13f)
              lineTo(size.width * 0.79f, size.height * 0.17f)
              lineTo(size.width * 0.64f, size.height * 0.29f)
              lineTo(size.width * 0.70f, size.height * 0.34f)
              lineTo(size.width * 0.56f, size.height * 0.46f)
            }
            val branchBolt = Path().apply {
              moveTo(size.width * 0.72f, size.height * 0.13f)
              lineTo(size.width * 0.86f, size.height * 0.22f)
              lineTo(size.width * 0.82f, size.height * 0.27f)
            }
            drawPath(
              path = mainBolt,
              color = ElectricCyan.copy(alpha = boltAlpha * 0.45f),
              style = Stroke(width = 7.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
            drawPath(
              path = mainBolt,
              color = Color(0xFFE0FCFF).copy(alpha = boltAlpha),
              style = Stroke(width = 1.6.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
            drawPath(
              path = branchBolt,
              color = CyberViolet.copy(alpha = boltAlpha * 0.55f),
              style = Stroke(width = 3.2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
            drawPath(
              path = branchBolt,
              color = Color(0xFFE0FCFF).copy(alpha = boltAlpha * 0.78f),
              style = Stroke(width = 1.1.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
          }

          if (secondaryPulse > 0.02f) {
            val boltAlpha = (secondaryPulse * 0.36f).coerceIn(0f, 0.48f)
            drawRect(
              brush = Brush.radialGradient(
                colors = listOf(CyberViolet.copy(alpha = boltAlpha * 0.26f), Color.Transparent),
                center = Offset(size.width * 0.18f, size.height * 0.72f),
                radius = size.minDimension * 0.65f,
              ),
            )
            val leftArc = Path().apply {
              moveTo(size.width * 0.12f, size.height * 0.52f)
              lineTo(size.width * 0.22f, size.height * 0.62f)
              lineTo(size.width * 0.16f, size.height * 0.67f)
              lineTo(size.width * 0.27f, size.height * 0.79f)
            }
            drawPath(
              path = leftArc,
              color = NeonEmerald.copy(alpha = boltAlpha * 0.42f),
              style = Stroke(width = 5.5.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
            drawPath(
              path = leftArc,
              color = Color(0xFFD8FFF4).copy(alpha = boltAlpha * 0.85f),
              style = Stroke(width = 1.4.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round),
            )
          }
        }
      }

      val effOrbBreath = (orbBreath * lightingMultiplier).coerceIn(0f, 0.38f)
      BoxWithConstraints(
        modifier = Modifier
          .fillMaxSize()
          .background(
            Brush.radialGradient(
              colors = if (isVip) {
                listOf(
                  RoyalGold.copy(alpha = effOrbBreath * 1.35f),
                  RoyalAmber.copy(alpha = effOrbBreath * 0.65f),
                  Color.Transparent,
                )
              } else {
                listOf(
                  ElectricCyan.copy(alpha = effOrbBreath * 0.9f),
                  ChampagneGold.copy(alpha = effOrbBreath * 0.35f),
                  Color.Transparent,
                )
              },
              center = Offset(180f, 160f),
              radius = 980f,
            ),
          )
          .background(
            Brush.radialGradient(
              colors = if (isVip) {
                listOf(
                  ElectricCyan.copy(alpha = effOrbBreath * 0.72f),
                  NeonEmerald.copy(alpha = effOrbBreath * 0.65f),
                  CyberViolet.copy(alpha = effOrbBreath * 0.48f),
                  Color.Transparent,
                )
              } else {
                listOf(
                  NeonEmerald.copy(alpha = effOrbBreath * 0.55f),
                  CyberViolet.copy(alpha = effOrbBreath * 0.45f),
                  Color.Transparent,
                )
              },
              center = Offset(900f, 1600f),
              radius = 1150f,
            ),
          )
          .padding(innerPadding),
      ) {
        Column(
          modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 760.dp)
            .align(Alignment.TopCenter)
            .graphicsLayer {
              alpha = entryAlpha
              translationY = entryShiftDp.dp.toPx()
            }
            .padding(horizontal = 8.dp, vertical = 5.dp),
          verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
          val isDeviceBlocked = state.vipState.isBlocked && !state.vipState.isAdmin
          val isLockedForMaintenance = state.globalConfig.maintenanceMode && !state.vipState.isAdmin
          val launchBlocked = isDeviceBlocked || isLockedForMaintenance
          val requiresVipGate = state.globalConfig.vipOnlyLaunch && !isVip && !state.vipState.isAdmin
          val isInputLocked = state.globalConfig.terminalInputLocked && !state.vipState.isAdmin
          val allowFloat = state.globalConfig.allowFloatingWindow || state.vipState.isAdmin

          CyberHeaderStrip(
            state = state,
            neonBrush = neonEdgeBrush,
            rgbSweepBrush = rgbSweepBrush,
            rgbAngle = rgbAngle,
            lightingMultiplier = lightingMultiplier,
            onVipClick = {
              viewModel.onVipDialogOpened()
              showVipDialog = true
            },
            onLoginOrAdminClick = viewModel::onHeaderLoginClicked,
          )

          AnimatedVisibility(visible = state.globalConfig.announcement.isNotBlank()) {
            val bannerColor = when (state.globalConfig.bannerAccent.uppercase()) {
              "CYAN" -> ElectricCyan
              "EMERALD" -> NeonEmerald
              "CRIMSON" -> SignalCrimson
              else -> RoyalGold
            }
            val bannerTextColor = when (state.globalConfig.bannerAccent.uppercase()) {
              "CYAN" -> ElectricCyan
              "EMERALD" -> NeonEmerald
              "CRIMSON" -> SignalCrimson
              else -> ImperialGoldBright
            }
            Surface(
              color = bannerColor.copy(alpha = 0.14f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, bannerColor.copy(alpha = 0.48f)),
              modifier = Modifier
                .fillMaxWidth()
                .testTag("global_announcement_banner"),
            ) {
              Row(
                modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                Icon(
                  imageVector = AppIcons.Campaign,
                  contentDescription = null,
                  tint = bannerColor,
                  modifier = Modifier.size(14.dp),
                )
                Text(
                  text = state.globalConfig.announcement,
                  style = MaterialTheme.typography.labelSmall,
                  color = bannerTextColor,
                  maxLines = 2,
                  overflow = TextOverflow.Ellipsis,
                )
              }
            }
          }

          val showTopNotif = state.globalConfig.notifEnabled &&
            !state.isTopNotificationDismissed &&
            (state.globalConfig.notifTitle.isNotBlank() || state.globalConfig.notifMessage.isNotBlank())
          AnimatedVisibility(visible = showTopNotif) {
            val notifAccentColor = when (state.globalConfig.notifAccent.uppercase()) {
              "GOLD" -> RoyalGold
              "EMERALD" -> NeonEmerald
              "CRIMSON" -> SignalCrimson
              else -> ElectricCyan
            }
            Surface(
              color = notifAccentColor.copy(alpha = 0.14f),
              shape = RoundedCornerShape(12.dp),
              border = BorderStroke(1.2.dp, notifAccentColor.copy(alpha = 0.62f)),
              modifier = Modifier
                .fillMaxWidth()
                .testTag("top_admin_notification_banner"),
            ) {
              Row(
                modifier = Modifier.padding(start = 10.dp, end = 2.dp, top = 4.dp, bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Icon(
                  imageVector = AppIcons.AutoAwesome,
                  contentDescription = null,
                  tint = notifAccentColor,
                  modifier = Modifier.size(16.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                  if (state.globalConfig.notifTitle.isNotBlank()) {
                    Text(
                      text = state.globalConfig.notifTitle,
                      style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                      color = notifAccentColor,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                    )
                  }
                  if (state.globalConfig.notifMessage.isNotBlank()) {
                    Text(
                      text = state.globalConfig.notifMessage,
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.onSurface,
                      maxLines = 3,
                      overflow = TextOverflow.Ellipsis,
                    )
                  }
                }
                IconButton(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    viewModel.dismissTopNotification()
                  },
                  modifier = Modifier
                    .size(48.dp)
                    .testTag("dismiss_top_notification_btn"),
                ) {
                  Icon(
                    imageVector = Icons.Default.Close,
                    contentDescription = "Dismiss notification",
                    tint = notifAccentColor,
                    modifier = Modifier.size(16.dp),
                  )
                }
              }
            }
          }

          val effectiveGroupUrl = state.globalConfig.groupJoinUrl.ifBlank { state.globalConfig.channelUrl }
          val showGroupJoinBanner = state.globalConfig.groupJoinEnabled && effectiveGroupUrl.isNotBlank()
          AnimatedVisibility(visible = showGroupJoinBanner) {
            Surface(
              color = ElectricCyan.copy(alpha = 0.13f),
              shape = RoundedCornerShape(12.dp),
              border = BorderStroke(1.1.dp, ElectricCyan.copy(alpha = 0.58f)),
              modifier = Modifier
                .fillMaxWidth()
                .testTag("user_group_join_banner"),
            ) {
              Row(
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
              ) {
                Icon(
                  imageVector = AppIcons.People,
                  contentDescription = null,
                  tint = ElectricCyan,
                  modifier = Modifier.size(18.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text = state.globalConfig.groupJoinTitle.ifBlank { "Join Official Group" },
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                    color = ElectricCyan,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                  if (state.globalConfig.groupJoinMessage.isNotBlank()) {
                    Text(
                      text = state.globalConfig.groupJoinMessage,
                      style = MaterialTheme.typography.labelSmall,
                      color = MaterialTheme.colorScheme.onSurfaceVariant,
                      maxLines = 2,
                      overflow = TextOverflow.Ellipsis,
                    )
                  }
                }
                Button(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    openSafeExternalUrl(effectiveGroupUrl)
                  },
                  shape = RoundedCornerShape(999.dp),
                  colors = ButtonDefaults.buttonColors(
                    containerColor = ElectricCyan,
                    contentColor = Color(0xFF041418),
                  ),
                  contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                  modifier = Modifier
                    .height(36.dp)
                    .testTag("user_group_join_button"),
                ) {
                  Text(
                    text = "Join Group",
                    style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.ExtraBold),
                  )
                }
              }
            }
          }

          AnimatedVisibility(visible = isDeviceBlocked) {
            Surface(
              color = SignalCrimson.copy(alpha = 0.16f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.2.dp, SignalCrimson.copy(alpha = 0.65f)),
              modifier = Modifier
                .fillMaxWidth()
                .testTag("device_blocked_banner"),
            ) {
              Row(
                modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
              ) {
                Icon(
                  imageVector = AppIcons.Block,
                  contentDescription = null,
                  tint = SignalCrimson,
                  modifier = Modifier.size(16.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text = stringResource(R.string.device_blocked_title),
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                    color = SignalCrimson,
                  )
                  Text(
                    text = state.vipState.blockReason.ifBlank { stringResource(R.string.device_blocked_subtitle) },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                if (state.globalConfig.supportUrl.isNotBlank()) {
                  OutlinedButton(
                    onClick = { openSafeExternalUrl(state.globalConfig.supportUrl) },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, ElectricCyan),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ElectricCyan),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    modifier = Modifier.height(32.dp),
                  ) {
                    Text("Support", style = MaterialTheme.typography.labelSmall)
                  }
                }
              }
            }
          }

          AnimatedVisibility(visible = isLockedForMaintenance && !isDeviceBlocked) {
            Surface(
              color = SignalCrimson.copy(alpha = 0.14f),
              shape = RoundedCornerShape(10.dp),
              border = BorderStroke(1.dp, SignalCrimson.copy(alpha = 0.5f)),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
              ) {
                Icon(
                  imageVector = AppIcons.WarningAmber,
                  contentDescription = null,
                  tint = SignalCrimson,
                  modifier = Modifier.size(16.dp),
                )
                Column(modifier = Modifier.weight(1f)) {
                  Text(
                    text = stringResource(R.string.maintenance_title),
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
                    color = SignalCrimson,
                  )
                  Text(
                    text = state.globalConfig.maintenanceMessage.ifBlank { stringResource(R.string.maintenance_subtitle) },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                  )
                }
                if (state.globalConfig.supportUrl.isNotBlank()) {
                  OutlinedButton(
                    onClick = { openSafeExternalUrl(state.globalConfig.supportUrl) },
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, ElectricCyan),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = ElectricCyan),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp),
                    modifier = Modifier.height(32.dp),
                  ) {
                    Text("Support", style = MaterialTheme.typography.labelSmall)
                  }
                }
              }
            }
          }

          AnimatedVisibility(visible = isVip) {
            VipUltraCommandDeck(
              remainingSeconds = state.vipState.remainingSeconds,
              activeKey = state.vipState.activeKey,
              isRunningOrInstalling = state.isRunningOrInstalling,
              isInputLocked = isInputLocked,
              showQuickMacros = state.globalConfig.showQuickMacros,
              allowFloatingWindow = allowFloat,
              vipWingsEnabled = state.globalConfig.vipWingsEnabled,
              macro1Label = state.globalConfig.macro1Label,
              macro1Command = state.globalConfig.macro1Command,
              macro2Label = state.globalConfig.macro2Label,
              macro2Command = state.globalConfig.macro2Command,
              neonBrush = neonEdgeBrush,
              onQuickInput = viewModel::sendQuickInput,
              onClearConsole = viewModel::clearConsole,
              onFloatClick = onFloatingButtonClick,
            )
          }

          CyberTerminalStage(
            lines = state.terminalLines,
            status = state.runnerStatus,
            isVip = isVip,
            terminalFontSizeSp = state.globalConfig.terminalFontSizeSp.coerceIn(8, 16),
            terminalLineSpacing = state.globalConfig.terminalLineSpacing,
            showLineNumbers = state.globalConfig.showLineNumbers,
            terminalWordWrap = state.globalConfig.terminalWordWrap,
            showCopyLogBtn = state.globalConfig.showCopyLogBtn,
            confirmDeleteAccount = state.globalConfig.confirmDeleteAccount,
            autoScrollTerminal = state.globalConfig.autoScrollTerminal,
            autoClearTopLogs = state.globalConfig.autoClearTopLogs,
            allowFloatingWindow = allowFloat,
            showDeleteAccountBtn = state.globalConfig.showDeleteAccountBtn,
            lightingMultiplier = lightingMultiplier,
            neonBrush = neonEdgeBrush,
            rgbSweepBrush = rgbSweepBrush,
            rgbAngle = rgbAngle,
            imeBottomPx = imeBottomPx,
            isOverlayVisible = state.isOverlayVisible,
            hasOverlayPermission = state.hasOverlayPermission,
            onToggleFloating = onFloatingButtonClick,
            onDeleteAccounts = viewModel::deleteAccounts,
            onSaveFourAccounts = viewModel::saveFourAccountsToTxt,
            modifier = Modifier
              .weight(1f)
              .fillMaxWidth(),
          )

          NeonPillActionRow(
            state = state,
            isVip = isVip,
            launchBlocked = launchBlocked,
            neonBrush = neonEdgeBrush,
            onStart = {
              if (requiresVipGate) {
                viewModel.onVipDialogOpened()
                showVipDialog = true
              } else {
                startWithPermissions()
              }
            },
            onStop = viewModel::stopSession,
            onRestart = {
              if (requiresVipGate) {
                viewModel.onVipDialogOpened()
                showVipDialog = true
              } else {
                viewModel.restartSession()
              }
            },
          )

          CyberCommandDock(
            value = state.commandInput,
            isRunningOrInstalling = state.isRunningOrInstalling,
            isVip = isVip,
            isInputLocked = isInputLocked,
            neonBrush = neonEdgeBrush,
            onValueChange = viewModel::onCommandInputChange,
            onSend = viewModel::sendCurrentCommand,
          )
        }
      }
    }
  }

  ModuleInstallWingsOverlay(
    status = state.packageInstallStatus,
    progressFraction = state.packageProgressFraction,
    progressText = state.packageProgressText,
    errorDetail = state.packageErrorDetail,
    isVip = isVip,
    neonEdgeBrush = neonEdgeBrush,
    rgbSweepBrush = rgbSweepBrush,
    rgbAngle = rgbAngle,
    onRetry = viewModel::retryPackageBootstrap,
  )

  VipUnlockCelebrationOverlay(
    keyId = state.vipUnlockCelebrationKey,
    durationLabel = state.vipUnlockCelebrationDuration,
    rgbSweepBrush = rgbSweepBrush,
    onDismiss = viewModel::dismissVipUnlockCelebration,
  )

  GamingIntroOverlay(
    visible = showGamingIntro,
    rgbSweepBrush = rgbSweepBrush,
    rgbAngle = rgbAngle,
    onEnterSystem = { showGamingIntro = false },
  )
  }
}

@Composable
private fun ModuleInstallWingsOverlay(
  status: PackageInstallStatus,
  progressFraction: Float,
  progressText: String,
  errorDetail: String,
  isVip: Boolean,
  neonEdgeBrush: Brush,
  rgbSweepBrush: Brush,
  rgbAngle: Float,
  onRetry: () -> Unit,
) {
  val visible = status == PackageInstallStatus.IDLE ||
    status == PackageInstallStatus.CHECKING ||
    status == PackageInstallStatus.INSTALLING ||
    status == PackageInstallStatus.ERROR
  val isError = status == PackageInstallStatus.ERROR
  val targetProgress = when (status) {
    PackageInstallStatus.IDLE -> 0.04f
    PackageInstallStatus.CHECKING -> 0.08f
    else -> progressFraction.coerceIn(0.04f, 1f)
  }
  val animatedProgress by animateFloatAsState(
    targetValue = targetProgress,
    animationSpec = tween(durationMillis = 360, easing = FastOutSlowInEasing),
    label = "moduleInstallProgress",
  )
  val pct = (animatedProgress * 100f).toInt().coerceIn(0, 100)
  val accentColor = if (isError) SignalCrimson else if (isVip) ImperialGoldBright else ElectricCyan

  AnimatedVisibility(
    visible = visible,
    enter = fadeIn(tween(260)),
    exit = fadeOut(tween(340)),
  ) {
    Box(
      modifier = Modifier
        .fillMaxSize()
        .background(Color(0xEB040710))
        .background(
          Brush.radialGradient(
            colors = listOf(
              accentColor.copy(alpha = 0.20f),
              CyberViolet.copy(alpha = 0.14f),
              Color.Transparent,
            ),
            radius = 960f,
          ),
        )
        .clickable(enabled = true, onClick = {})
        .padding(horizontal = 22.dp, vertical = 20.dp),
      contentAlignment = Alignment.Center,
    ) {
      Surface(
        color = Color(0xFF0A101E),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(
          width = 1.8.dp,
          brush = if (isError) SolidColor(SignalCrimson.copy(alpha = 0.78f)) else neonEdgeBrush,
        ),
        shadowElevation = 22.dp,
        modifier = Modifier
          .fillMaxWidth()
          .widthIn(max = 420.dp)
          .testTag("package_install_banner"),
      ) {
        Column(
          modifier = Modifier
            .fillMaxWidth()
            .background(
              Brush.verticalGradient(
                colors = listOf(
                  accentColor.copy(alpha = 0.12f),
                  Color.Transparent,
                  CyberViolet.copy(alpha = 0.08f),
                ),
              ),
            )
            .padding(horizontal = 20.dp, vertical = 22.dp),
          horizontalAlignment = Alignment.CenterHorizontally,
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          Surface(
            color = accentColor.copy(alpha = 0.15f),
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(1.dp, accentColor.copy(alpha = 0.55f)),
          ) {
            Text(
              text = stringResource(R.string.pkg_overlay_badge),
              style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 1.1.sp,
                fontSize = 10.sp,
              ),
              color = accentColor,
              modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )
          }

          Image(
            painter = painterResource(R.drawable.img_a9x_emblem),
            contentDescription = "ARIYAN GLORY PRO A9X Emblem",
            contentScale = ContentScale.Crop,
            modifier = Modifier
              .size(width = 148.dp, height = 98.dp)
              .clip(RoundedCornerShape(16.dp))
              .border(1.4.dp, accentColor.copy(alpha = 0.65f), RoundedCornerShape(16.dp)),
          )

          VipAnimatedWingsCrest(
            isVipActive = !isError,
            wingsEnabled = true,
            rgbSweepBrush = rgbSweepBrush,
            rgbAngle = rgbAngle,
          )

          Text(
            text = if (isError) {
              stringResource(R.string.pkg_overlay_error_title)
            } else {
              stringResource(R.string.pkg_overlay_title)
            },
            style = MaterialTheme.typography.titleMedium.copy(
              fontWeight = FontWeight.ExtraBold,
              fontSize = 17.sp,
            ),
            color = if (isError) SignalCrimson else Color(0xFFF8FAFC),
            textAlign = TextAlign.Center,
          )

          Text(
            text = if (isError) {
              errorDetail.ifBlank { "Please check your internet connection and try again." }
            } else {
              stringResource(R.string.pkg_overlay_subtitle)
            },
            style = MaterialTheme.typography.bodySmall.copy(lineHeight = 18.sp),
            color = Color(0xFFB6C4DB),
            textAlign = TextAlign.Center,
          )

          if (!isError) {
            Column(
              modifier = Modifier.fillMaxWidth(),
              verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = progressText.ifBlank { stringResource(R.string.pkg_installing_title) },
                  fontFamily = JetBrainsMonoFamily,
                  fontSize = 11.sp,
                  fontWeight = FontWeight.Medium,
                  color = ElectricCyan,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                  modifier = Modifier.weight(1f),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Surface(
                  color = NeonEmerald.copy(alpha = 0.16f),
                  shape = RoundedCornerShape(999.dp),
                  border = BorderStroke(0.9.dp, NeonEmerald.copy(alpha = 0.6f)),
                ) {
                  Text(
                    text = "$pct%",
                    fontFamily = JetBrainsMonoFamily,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.ExtraBold,
                    color = NeonEmerald,
                    modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                  )
                }
              }

              LinearProgressIndicator(
                progress = { animatedProgress },
                color = if (isVip) ImperialGoldBright else ElectricCyan,
                trackColor = accentColor.copy(alpha = 0.16f),
                modifier = Modifier
                  .fillMaxWidth()
                  .height(7.dp)
                  .clip(RoundedCornerShape(999.dp)),
              )
            }
          } else {
            OutlinedButton(
              onClick = onRetry,
              shape = RoundedCornerShape(999.dp),
              border = BorderStroke(1.3.dp, NeonEmerald),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = NeonEmerald),
              contentPadding = PaddingValues(horizontal = 20.dp, vertical = 6.dp),
              modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("package_retry_button"),
            ) {
              Icon(
                imageVector = Icons.Default.Refresh,
                contentDescription = null,
                modifier = Modifier.size(16.dp),
              )
              Spacer(modifier = Modifier.width(6.dp))
              Text(
                text = stringResource(R.string.pkg_installing_retry),
                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
              )
            }
          }
        }
      }
    }
  }
}

@Composable
private fun PermanentCrackLockScreen(
  reason: String,
  deviceShieldId: String,
) {
  BackHandler {}
  val context = LocalContext.current
  val lifecycleOwner = LocalLifecycleOwner.current
  var isAlarmLifecycleActive by remember {
    mutableStateOf(lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED))
  }

  val alarmTransition = rememberInfiniteTransition(label = "tamperAlarmPulse")
  val alarmPulse by alarmTransition.animateFloat(
    initialValue = 0.35f,
    targetValue = 1f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 360, easing = LinearEasing),
      repeatMode = RepeatMode.Reverse,
    ),
    label = "alarmPulse",
  )

  val cameraManager = remember(context) {
    runCatching { context.getSystemService(Context.CAMERA_SERVICE) as? CameraManager }.getOrNull()
  }
  val hasFlashHardware = remember(context) {
    runCatching {
      context.packageManager?.hasSystemFeature(PackageManager.FEATURE_CAMERA_FLASH) == true
    }.getOrDefault(false)
  }
  val torchCameraId = remember(cameraManager, hasFlashHardware) {
    if (!hasFlashHardware || cameraManager == null) {
      null
    } else {
      runCatching {
        val ids = cameraManager.cameraIdList
        ids.firstOrNull { id ->
          val chars = cameraManager.getCameraCharacteristics(id)
          val hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
          val isBack = chars.get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK
          hasFlash && isBack
        } ?: ids.firstOrNull { id ->
          cameraManager.getCameraCharacteristics(id).get(CameraCharacteristics.FLASH_INFO_AVAILABLE) == true
        }
      }.getOrNull()
    }
  }
  val vibrator = remember(context) {
    runCatching {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        (context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
      } else {
        @Suppress("DEPRECATION")
        context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
      }
    }.getOrNull()
  }

  val silenceHardwareAlarm: () -> Unit = remember(cameraManager, torchCameraId, vibrator) {
    {
      if (torchCameraId != null) {
        runCatching { cameraManager?.setTorchMode(torchCameraId, false) }
      }
      runCatching { vibrator?.cancel() }
    }
  }

  DisposableEffect(lifecycleOwner, silenceHardwareAlarm) {
    val observer = LifecycleEventObserver { _, event ->
      when (event) {
        Lifecycle.Event.ON_RESUME,
        Lifecycle.Event.ON_START -> isAlarmLifecycleActive = true
        Lifecycle.Event.ON_PAUSE,
        Lifecycle.Event.ON_STOP -> {
          isAlarmLifecycleActive = false
          silenceHardwareAlarm()
        }
        else -> Unit
      }
    }
    lifecycleOwner.lifecycle.addObserver(observer)
    onDispose {
      lifecycleOwner.lifecycle.removeObserver(observer)
      silenceHardwareAlarm()
    }
  }

  LaunchedEffect(isAlarmLifecycleActive, torchCameraId, vibrator) {
    if (!isAlarmLifecycleActive) {
      silenceHardwareAlarm()
      return@LaunchedEffect
    }
    try {
      while (isActive) {
        if (torchCameraId != null) {
          runCatching { cameraManager?.setTorchMode(torchCameraId, true) }
        }
        runCatching {
          val v = vibrator
          if (v != null && v.hasVibrator()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
              v.vibrate(VibrationEffect.createOneShot(220L, VibrationEffect.DEFAULT_AMPLITUDE))
            } else {
              @Suppress("DEPRECATION")
              v.vibrate(220L)
            }
          }
        }
        delay(210L)
        if (torchCameraId != null) {
          runCatching { cameraManager?.setTorchMode(torchCameraId, false) }
        }
        delay(170L)
      }
    } finally {
      silenceHardwareAlarm()
    }
  }

  Scaffold(
    modifier = Modifier
      .fillMaxSize()
      .testTag("permanent_crack_lock_screen"),
    containerColor = Color(0xFF0A0306),
    contentWindowInsets = WindowInsets.safeDrawing,
  ) { innerPadding ->
    Box(
      modifier = Modifier
        .fillMaxSize()
        .background(
          Brush.verticalGradient(
            colors = listOf(
              Color(0xFF19040B),
              Color(0xFF0B0205),
              Color(0xFF16040A),
            ),
          ),
        )
        .background(
          Brush.radialGradient(
            colors = listOf(
              SignalCrimson.copy(alpha = 0.24f * alarmPulse),
              Color.Transparent,
            ),
            radius = 960f,
          ),
        )
        .padding(innerPadding)
        .padding(horizontal = 24.dp, vertical = 20.dp),
      contentAlignment = Alignment.Center,
    ) {
      Surface(
        color = Color(0xFF16080D),
        shape = RoundedCornerShape(24.dp),
        border = BorderStroke(1.8.dp, SignalCrimson.copy(alpha = 0.55f + 0.4f * alarmPulse)),
        shadowElevation = 18.dp,
        modifier = Modifier
          .fillMaxWidth()
          .widthIn(max = 460.dp),
      ) {
        Column(
          modifier = Modifier.padding(horizontal = 22.dp, vertical = 24.dp),
          horizontalAlignment = Alignment.CenterHorizontally,
          verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
          Surface(
            color = SignalCrimson.copy(alpha = 0.16f + 0.12f * alarmPulse),
            shape = CircleShape,
            border = BorderStroke(1.6.dp, SignalCrimson.copy(alpha = 0.6f + 0.35f * alarmPulse)),
            modifier = Modifier.size(68.dp),
          ) {
            Box(contentAlignment = Alignment.Center) {
              Icon(
                imageVector = AppIcons.GppBad,
                contentDescription = null,
                tint = SignalCrimson,
                modifier = Modifier.size(36.dp),
              )
            }
          }

          Surface(
            color = SignalCrimson.copy(alpha = 0.18f),
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(0.9.dp, SignalCrimson.copy(alpha = 0.65f)),
          ) {
            Text(
              text = stringResource(R.string.crack_lock_badge),
              style = MaterialTheme.typography.labelSmall.copy(
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 1.sp,
              ),
              color = SignalCrimson,
              modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )
          }

          Text(
            text = stringResource(R.string.crack_lock_title),
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.ExtraBold),
            color = Color(0xFFFFE4EA),
            textAlign = TextAlign.Center,
          )

          Text(
            text = stringResource(R.string.crack_lock_message),
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFFF3C5CE),
            textAlign = TextAlign.Center,
          )

          Surface(
            color = SignalAmber.copy(alpha = 0.14f + 0.08f * alarmPulse),
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.3.dp, SignalAmber.copy(alpha = 0.55f + 0.35f * alarmPulse)),
            modifier = Modifier
              .fillMaxWidth()
              .testTag("crack_lock_uninstall_notice"),
          ) {
            Column(
              modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
              verticalArrangement = Arrangement.spacedBy(5.dp),
              horizontalAlignment = Alignment.CenterHorizontally,
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                Icon(
                  imageVector = AppIcons.WarningAmber,
                  contentDescription = null,
                  tint = SignalAmber,
                  modifier = Modifier.size(18.dp),
                )
                Text(
                  text = stringResource(R.string.crack_lock_uninstall_title),
                  style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.4.sp,
                  ),
                  color = SignalAmber,
                  textAlign = TextAlign.Center,
                )
              }
              Text(
                text = stringResource(R.string.crack_lock_uninstall_message),
                style = MaterialTheme.typography.bodySmall.copy(lineHeight = 17.sp),
                color = Color(0xFFFFF0D4),
                textAlign = TextAlign.Center,
              )
              Text(
                text = stringResource(R.string.crack_lock_alarm_active),
                fontFamily = JetBrainsMonoFamily,
                fontSize = 9.5.sp,
                fontWeight = FontWeight.ExtraBold,
                color = SignalCrimson.copy(alpha = 0.65f + 0.35f * alarmPulse),
                textAlign = TextAlign.Center,
              )
            }
          }

          Surface(
            color = Color(0xFF210A11),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(0.9.dp, SignalCrimson.copy(alpha = 0.4f)),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(
              modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
              verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
              Text(
                text = "DETECTION: $reason",
                fontFamily = JetBrainsMonoFamily,
                fontSize = 10.5.sp,
                fontWeight = FontWeight.Bold,
                color = SignalCrimson,
              )
              if (deviceShieldId.isNotBlank()) {
                Text(
                  text = "DEVICE ID: ${deviceShieldId.take(16).uppercase()}",
                  fontFamily = JetBrainsMonoFamily,
                  fontSize = 10.sp,
                  color = Color(0xFFD998A6),
                )
              }
            }
          }
        }
      }
    }
  }
}

private data class LauncherSwirlDropSpec(
  val phaseShift: Float,
  val startOrbitDeg: Float,
  val orbitSweepDeg: Float,
  val baseDriftDp: Float,
  val swayAmplitudeDp: Float,
  val swayCycles: Float,
  val swayPhaseRad: Float,
  val headColor: Color,
  val tailColor: Color,
)

private val LauncherSwirlDrops = listOf(
  LauncherSwirlDropSpec(
    phaseShift = 0.00f,
    startOrbitDeg = 32f,
    orbitSweepDeg = 72f,
    baseDriftDp = -5.5f,
    swayAmplitudeDp = 8.5f,
    swayCycles = 1.65f,
    swayPhaseRad = 0.0f,
    headColor = Color(0xFF00E5FF),
    tailColor = Color(0xFF00F59B),
  ),
  LauncherSwirlDropSpec(
    phaseShift = 0.23f,
    startOrbitDeg = 148f,
    orbitSweepDeg = -68f,
    baseDriftDp = 5.0f,
    swayAmplitudeDp = 9.0f,
    swayCycles = 1.8f,
    swayPhaseRad = 1.9f,
    headColor = Color(0xFFFFE599),
    tailColor = Color(0xFFEC4899),
  ),
  LauncherSwirlDropSpec(
    phaseShift = 0.48f,
    startOrbitDeg = 60f,
    orbitSweepDeg = 55f,
    baseDriftDp = 0.5f,
    swayAmplitudeDp = 10.0f,
    swayCycles = 2.0f,
    swayPhaseRad = 3.2f,
    headColor = Color(0xFF00F59B),
    tailColor = Color(0xFF00E5FF),
  ),
  LauncherSwirlDropSpec(
    phaseShift = 0.72f,
    startOrbitDeg = 122f,
    orbitSweepDeg = -58f,
    baseDriftDp = -3.0f,
    swayAmplitudeDp = 8.0f,
    swayCycles = 1.5f,
    swayPhaseRad = 4.6f,
    headColor = Color(0xFFF472B6),
    tailColor = Color(0xFFA855F7),
  ),
)

@Composable
private fun FixedCornerFloatLauncher(
  isVip: Boolean,
  isOverlayVisible: Boolean,
  hasOverlayPermission: Boolean,
  rgbSweepBrush: Brush,
  rgbAngle: Float,
  onClick: () -> Unit,
  modifier: Modifier = Modifier,
  runnerStatus: RunnerStatus = RunnerStatus.IDLE,
) {
  val cdFloating = stringResource(R.string.cd_floating_toggle)
  val dotColor = when {
    isOverlayVisible -> Color(0xFF34D399)
    runnerStatus == RunnerStatus.ERROR -> Color(0xFFFB7185)
    runnerStatus == RunnerStatus.RUNNING -> Color(0xFF34D399)
    isVip -> Color(0xFFFFE599)
    hasOverlayPermission -> Color(0xFFFBBF24)
    else -> SignalAmber
  }

  val sparkleTransition = rememberInfiniteTransition(label = "launcherSparkle")
  val rainPhase by sparkleTransition.animateFloat(
    initialValue = 0f,
    targetValue = 1f,
    animationSpec = infiniteRepeatable(
      animation = tween(durationMillis = 5600, easing = LinearEasing),
      repeatMode = RepeatMode.Restart,
    ),
    label = "launcherRainPhase",
  )

  val crownBrush = remember(isVip) {
    if (isVip) {
      Brush.sweepGradient(
        listOf(
          Color(0xFFFFE599),
          Color.Transparent,
          Color(0xDD00E5FF),
          Color.Transparent,
          Color(0xDDFF6EC7),
          Color.Transparent,
          Color(0xFFFFE599),
        ),
      )
    } else {
      Brush.sweepGradient(
        listOf(
          Color(0xEE00E5FF),
          Color.Transparent,
          Color(0xCC00F59B),
          Color.Transparent,
          Color(0xDDFFFFFF),
          Color.Transparent,
          Color(0xEE00E5FF),
        ),
      )
    }
  }

  Box(
    contentAlignment = Alignment.Center,
    modifier = modifier.size(48.dp),
  ) {
    Canvas(modifier = Modifier.fillMaxSize()) {
      val ringStroke = (if (isVip) 3.4.dp else 2.8.dp).toPx()
      val ringOuterRadius = (size.minDimension / 2f) - 1.5.dp.toPx()
      if (ringOuterRadius <= 0f) return@Canvas

      val breath = 0.86f + 0.14f * sin(rainPhase * 4f * PI.toFloat())
      val cx = center.x
      val cy = center.y

      // 1. Rich full-perimeter atmospheric radial glow halo
      val auraRadius = ringOuterRadius + 9.5.dp.toPx()
      drawCircle(
        brush = Brush.radialGradient(
          0.44f to if (isVip) Color(0xB5FFD166).copy(alpha = 0.72f * breath) else Color(0x8C00E5FF).copy(alpha = 0.62f * breath),
          0.66f to if (isVip) Color(0x6E00E5FF).copy(alpha = 0.45f * breath) else Color(0x5400F59B).copy(alpha = 0.38f * breath),
          0.85f to if (isVip) Color(0x34EC4899).copy(alpha = 0.24f * breath) else Color(0x2A8B5CF6).copy(alpha = 0.20f * breath),
          1.00f to Color.Transparent,
          center = center,
          radius = auraRadius,
        ),
        radius = auraRadius,
      )

      // 2. Soft continuous outer perimeter rim halo
      val outerGlowRadius = ringOuterRadius + 2.0.dp.toPx()
      rotate(degrees = rgbAngle, pivot = center) {
        drawCircle(
          brush = rgbSweepBrush,
          radius = outerGlowRadius,
          style = Stroke(width = (if (isVip) 3.2.dp else 2.5.dp).toPx()),
          alpha = (if (isVip) 0.58f else 0.46f) * breath,
        )
      }

      // 3. Counter-rotating dual crown light arcs
      val crownRadius = ringOuterRadius + 4.2.dp.toPx()
      val crownTopLeft = Offset(cx - crownRadius, cy - crownRadius)
      val crownSize = Size(crownRadius * 2f, crownRadius * 2f)
      val baseAngle = -rgbAngle * 0.85f
      val arcSweep = if (isVip) 82f else 68f
      rotate(degrees = baseAngle, pivot = center) {
        drawArc(
          brush = crownBrush,
          startAngle = 0f,
          sweepAngle = arcSweep,
          useCenter = false,
          topLeft = crownTopLeft,
          size = crownSize,
          style = Stroke(width = 2.1.dp.toPx(), cap = StrokeCap.Round),
          alpha = if (isVip) 0.92f else 0.78f,
        )
        drawArc(
          brush = crownBrush,
          startAngle = 180f,
          sweepAngle = arcSweep,
          useCenter = false,
          topLeft = crownTopLeft,
          size = crownSize,
          style = Stroke(width = 2.1.dp.toPx(), cap = StrokeCap.Round),
          alpha = if (isVip) 0.92f else 0.78f,
        )
      }

      // 4. Three continuously orbiting white-core perimeter sparks
      val sparkAngles = floatArrayOf(rgbAngle, rgbAngle + 120f, rgbAngle + 240f)
      val sparkColors = if (isVip) {
        arrayOf(Color(0xFFFFE599), Color(0xFF00E5FF), Color(0xFFEC4899))
      } else {
        arrayOf(Color(0xFF00E5FF), Color(0xFF00F59B), Color(0xFFA855F7))
      }
      for (i in sparkAngles.indices) {
        val rad = Math.toRadians(sparkAngles[i].toDouble())
        val sparkCenter = Offset(
          x = cx + crownRadius * cos(rad).toFloat(),
          y = cy + crownRadius * sin(rad).toFloat(),
        )
        val c = sparkColors[i]
        drawCircle(color = c.copy(alpha = 0.45f), radius = 3.6.dp.toPx(), center = sparkCenter)
        drawCircle(color = c.copy(alpha = 0.92f), radius = 1.65.dp.toPx(), center = sparkCenter)
        drawCircle(color = Color.White.copy(alpha = 0.85f), radius = 0.75.dp.toPx(), center = sparkCenter)
      }

      // 5. Periodic swirling & swaying luminous comet droplets + top-arch shimmer
      val maxFallTravel = 15.dp.toPx()
      val orbitDropRadius = ringOuterRadius + 2.4.dp.toPx()
      fun dropPos(spec: LauncherSwirlDropSpec, p: Float): Offset {
        val swirlSplit = 0.28f
        return if (p <= swirlSplit) {
          val st = (p / swirlSplit).coerceIn(0f, 1f)
          val deg = spec.startOrbitDeg + spec.orbitSweepDeg * st
          val rad = Math.toRadians(deg.toDouble())
          Offset(
            x = cx + orbitDropRadius * cos(rad).toFloat(),
            y = cy + orbitDropRadius * sin(rad).toFloat(),
          )
        } else {
          val ft = ((p - swirlSplit) / (1f - swirlSplit)).coerceIn(0f, 1f)
          val detachRad = Math.toRadians((spec.startOrbitDeg + spec.orbitSweepDeg).toDouble())
          val startX = cx + orbitDropRadius * cos(detachRad).toFloat()
          val startY = cy + orbitDropRadius * sin(detachRad).toFloat()
          val swayEnvelope = sin(ft * PI.toFloat()).coerceAtLeast(0.28f)
          val swayX = sin(ft * spec.swayCycles * 2f * PI.toFloat() + spec.swayPhaseRad) *
            spec.swayAmplitudeDp.dp.toPx() * swayEnvelope
          val smoothOffset = spec.baseDriftDp.dp.toPx() * ft
          val fallY = maxFallTravel * (ft * 0.85f + ft * ft * 0.15f)
          Offset(
            x = startX + smoothOffset + swayX,
            y = startY + fallY,
          )
        }
      }

      for (spec in LauncherSwirlDrops) {
        val localT = (rainPhase + spec.phaseShift) % 1f
        if (localT < 0.06f || localT > 0.72f) continue
        val p = (localT - 0.06f) / 0.66f
        val alphaFactor = when {
          p < 0.16f -> p / 0.16f
          p > 0.72f -> (1f - p) / 0.28f
          else -> 1f
        }.coerceIn(0f, 1f)

        val headColor = if (isVip && spec.headColor == Color(0xFF00E5FF)) {
          Color(0xFFFFE599)
        } else {
          spec.headColor
        }

        val segments = 6
        val trailWindow = 0.16f
        for (seg in 0 until segments) {
          val segEndFrac = seg.toFloat() / segments
          val segStartFrac = (seg + 1).toFloat() / segments
          val pEnd = (p - segEndFrac * trailWindow).coerceAtLeast(0f)
          val pStart = (p - segStartFrac * trailWindow).coerceAtLeast(0f)
          if (pEnd <= pStart) continue
          val prevPos = dropPos(spec, pStart)
          val curPos = dropPos(spec, pEnd)
          val segAlpha = ((1f - segEndFrac) * 0.82f * alphaFactor).coerceIn(0f, 1f)
          drawLine(
            color = (if (seg < 2) headColor else spec.tailColor).copy(alpha = segAlpha),
            start = prevPos,
            end = curPos,
            strokeWidth = (2.3.dp - (seg * 0.26f).dp).toPx().coerceAtLeast(0.75.dp.toPx()),
            cap = StrokeCap.Round,
          )
        }

        val headPos = dropPos(spec, p)
        val tipAlpha = (0.96f * alphaFactor).coerceIn(0f, 1f)
        drawCircle(
          color = headColor.copy(alpha = tipAlpha * 0.42f),
          radius = 4.0.dp.toPx(),
          center = headPos,
        )
        drawCircle(
          color = headColor.copy(alpha = tipAlpha),
          radius = 1.9.dp.toPx(),
          center = headPos,
        )
        drawCircle(
          color = Color.White.copy(alpha = tipAlpha * 0.9f),
          radius = 0.8.dp.toPx(),
          center = headPos,
        )
      }

      val topT = (rainPhase + 0.31f) % 1f
      if (topT in 0.08f..0.42f) {
        val tp = (topT - 0.08f) / 0.34f
        val tAlpha = ((1f - abs(tp - 0.5f) * 2f) * 0.92f).coerceIn(0f, 1f)
        val rad = Math.toRadians((-140f + tp * 100f).toDouble())
        val shimmerPos = Offset(
          x = cx + crownRadius * cos(rad).toFloat(),
          y = cy + crownRadius * sin(rad).toFloat(),
        )
        val shimmerColor = if (isVip) Color(0xFFFFE599) else Color(0xFF00E5FF)
        drawCircle(color = shimmerColor.copy(alpha = tAlpha * 0.45f), radius = 4.0.dp.toPx(), center = shimmerPos)
        drawCircle(color = shimmerColor.copy(alpha = tAlpha), radius = 1.8.dp.toPx(), center = shimmerPos)
        drawCircle(color = Color.White.copy(alpha = tAlpha * 0.85f), radius = 0.75.dp.toPx(), center = shimmerPos)
      }

      // 6. Primary rotating metallic / RGB outer sweep bezel with luminous bloom
      val ringRadius = ringOuterRadius - ringStroke * 0.5f
      rotate(degrees = rgbAngle, pivot = center) {
        drawCircle(
          brush = rgbSweepBrush,
          radius = ringRadius,
          style = Stroke(width = ringStroke + (if (isVip) 5.2.dp else 4.0.dp).toPx()),
          alpha = (if (isVip) 0.67f else 0.53f) * breath,
        )
        drawCircle(
          brush = rgbSweepBrush,
          radius = ringRadius,
          style = Stroke(width = ringStroke),
        )
      }

      // 7. Sculpted dark obsidian core disc + curved specular glass dome reflection + inner bevel
      val innerRadius = (ringOuterRadius - ringStroke + 0.6.dp.toPx()).coerceAtLeast(1f)
      drawCircle(
        brush = Brush.verticalGradient(
          colors = listOf(Color(0xFF182338), Color(0xFF0B111E), Color(0xFF05080F)),
          startY = cy - innerRadius,
          endY = cy + innerRadius,
        ),
        radius = innerRadius,
      )
      drawOval(
        brush = Brush.verticalGradient(
          0.00f to Color(0x42FFFFFF),
          0.65f to Color(0x12FFFFFF),
          1.00f to Color.Transparent,
          startY = cy - innerRadius,
          endY = cy + 2.dp.toPx(),
        ),
        topLeft = Offset(cx - innerRadius + 2.dp.toPx(), cy - innerRadius + 1.dp.toPx()),
        size = Size((innerRadius - 2.dp.toPx()) * 2f, innerRadius + 1.dp.toPx()),
      )
      drawCircle(
        color = if (isVip) Color(0xAAFFE599) else Color(0x7700E5FF),
        radius = (innerRadius - 0.6.dp.toPx()).coerceAtLeast(1f),
        style = Stroke(width = 0.9.dp.toPx()),
      )

      // 8. Jewel-cut status orb with glowing halo & white specular dot
      val dotCenter = Offset(cx, cy + 9.2.dp.toPx())
      val pulse = 0.88f + 0.24f * sin(rainPhase * 4f * PI.toFloat())
      drawCircle(
        color = dotColor.copy(alpha = if (isVip) 0.50f else 0.36f),
        radius = 5.0.dp.toPx() * pulse,
        center = dotCenter,
      )
      drawCircle(
        color = dotColor,
        radius = 3.0.dp.toPx(),
        center = dotCenter,
      )
      drawCircle(
        color = Color(0xEEFFFFFF),
        radius = 1.05.dp.toPx(),
        center = Offset(dotCenter.x - 0.7.dp.toPx(), dotCenter.y - 0.7.dp.toPx()),
      )
    }

    Surface(
      onClick = onClick,
      shape = CircleShape,
      color = Color.Transparent,
      modifier = Modifier
        .fillMaxSize()
        .semantics { contentDescription = cdFloating }
        .testTag("floating_toggle_button"),
    ) {
      Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
          .fillMaxSize()
          .padding(bottom = 8.dp),
      ) {
        Text(
          text = "A9X",
          style = MaterialTheme.typography.labelMedium.copy(
            fontSize = 11.5.sp,
            fontWeight = FontWeight.ExtraBold,
            letterSpacing = 0.7.sp,
            shadow = Shadow(
              color = if (isVip) Color(0xAAFFD166) else Color(0x9900E5FF),
              offset = Offset(0f, 1.5f),
              blurRadius = if (isVip) 10f else 7f,
            ),
          ),
          color = if (isVip) Color(0xFFFBF3DC) else Color(0xFFF8FAFC),
          maxLines = 1,
        )
      }
    }
  }
}

@Composable
private fun CyberHeaderStrip(
  state: PyRunnerUiState,
  neonBrush: Brush,
  rgbSweepBrush: Brush,
  rgbAngle: Float,
  lightingMultiplier: Float,
  onVipClick: () -> Unit,
  onLoginOrAdminClick: () -> Unit,
) {
  val context = LocalContext.current
  val isVip = state.vipState.vipActive
  val isAdmin = state.vipState.isAdmin
  val cfg = state.globalConfig
  val statusColor = when (state.runnerStatus) {
    RunnerStatus.IDLE -> if (isVip) RoyalGold else ElectricCyan
    RunnerStatus.INSTALLING -> SignalAmber
    RunnerStatus.RUNNING -> NeonEmerald
    RunnerStatus.STOPPED -> MaterialTheme.colorScheme.onSurfaceVariant
    RunnerStatus.ERROR -> SignalCrimson
  }

  val statusLabel = when (state.runnerStatus) {
    RunnerStatus.IDLE -> stringResource(R.string.status_idle)
    RunnerStatus.INSTALLING -> stringResource(R.string.status_installing)
    RunnerStatus.RUNNING -> stringResource(R.string.status_running)
    RunnerStatus.STOPPED -> stringResource(R.string.status_stopped)
    RunnerStatus.ERROR -> stringResource(R.string.status_error)
  }

  val pulseTransition = rememberInfiniteTransition(label = "statusPulse")
  val pulseAlpha by pulseTransition.animateFloat(
    initialValue = 1f,
    targetValue = 0.25f,
    animationSpec = infiniteRepeatable(tween(750), RepeatMode.Reverse),
    label = "pulseAlpha",
  )
  val dotAlpha = if (state.isRunningOrInstalling) pulseAlpha else 1f
  val avatarSize = if (cfg.compactHeaderMode) 24.dp else 28.dp
  val headerVPad = if (cfg.compactHeaderMode) 1.dp else 2.dp

  Surface(
    color = if (isVip) ObsidianGoldGlass else ObsidianFrost,
    shape = RoundedCornerShape(14.dp),
    shadowElevation = if (isVip) 14.dp else 8.dp,
    modifier = Modifier
      .fillMaxWidth()
      .border(if (isVip) 1.7.dp else 1.1.dp, neonBrush, RoundedCornerShape(14.dp)),
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .background(
          Brush.verticalGradient(
            colors = if (isVip) {
              listOf(
                RoyalGold.copy(alpha = 0.14f),
                DeepGoldSurface.copy(alpha = 0.52f),
                Color(0xFF0A0803),
              )
            } else {
              listOf(
                GlassTopSpecular.copy(alpha = 0.08f),
                SovereignPanelBase.copy(alpha = 0.86f),
                Color(0xFF060A14),
              )
            },
          ),
        )
        .padding(start = 9.dp, end = 6.dp, top = headerVPad + 2.dp, bottom = headerVPad + 2.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.SpaceBetween,
    ) {
      Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.weight(1f),
      ) {
        var logoTapCount by remember { mutableIntStateOf(0) }
        var lastLogoTapElapsedMs by remember { mutableLongStateOf(0L) }
        val logoInteractionSource = remember { MutableInteractionSource() }
        Box(
          contentAlignment = Alignment.Center,
          modifier = Modifier
            .size(48.dp)
            .clickable(
              interactionSource = logoInteractionSource,
              indication = null,
            ) {
              val nowElapsed = SystemClock.elapsedRealtime()
              logoTapCount = if (nowElapsed - lastLogoTapElapsedMs <= 1800L) logoTapCount + 1 else 1
              lastLogoTapElapsedMs = nowElapsed
              if (logoTapCount >= 5) {
                logoTapCount = 0
                lastLogoTapElapsedMs = 0L
                onLoginOrAdminClick()
              }
            }
            .testTag("header_logo_secret_trigger"),
        ) {
          Box(
            modifier = Modifier
              .size(avatarSize + 2.dp)
              .clip(CircleShape)
              .background(
                Brush.radialGradient(
                  colors = listOf(
                    (if (isVip) RoyalGold else statusColor).copy(alpha = 0.25f),
                    Color.Transparent,
                  ),
                ),
                CircleShape,
              )
              .border(1.5.dp, if (isVip) ImperialGoldBright else statusColor, CircleShape),
            contentAlignment = Alignment.Center,
          ) {
            Image(
              painter = painterResource(R.drawable.app_icon_fg_1795872182028),
              contentDescription = stringResource(R.string.app_name),
              contentScale = ContentScale.Crop,
              modifier = Modifier.fillMaxSize(),
            )
          }
        }
        Spacer(modifier = Modifier.width(4.dp))
        Column(modifier = Modifier.weight(1f)) {
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(5.dp),
          ) {
            Text(
              text = cfg.appTitleOverride.ifBlank { stringResource(R.string.app_name) },
              style = MaterialTheme.typography.titleMedium.copy(
                fontSize = if (cfg.compactHeaderMode) 11.5.sp else 12.5.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 0.3.sp,
              ),
              color = if (isVip) ChampagneGold else MaterialTheme.colorScheme.onSurface,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
              modifier = Modifier.weight(1f, fill = false),
            )
            if (isVip) {
              Surface(
                color = Color.Transparent,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(0.9.dp, ImperialGoldBright.copy(alpha = 0.85f)),
              ) {
                Text(
                  text = stringResource(R.string.vip_pro_header_tag),
                  style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 7.5.sp,
                    fontWeight = FontWeight.ExtraBold,
                    letterSpacing = 0.6.sp,
                  ),
                  color = OnRoyalGold,
                  modifier = Modifier
                    .background(
                      Brush.horizontalGradient(
                        colors = listOf(ImperialGoldBright, RoyalGold),
                      ),
                    )
                    .padding(horizontal = 5.dp, vertical = 1.5.dp),
                )
              }
            }
          }

          if (state.isGatewayConnected) {
            val cdConnectedIndicator = stringResource(R.string.cd_connected_indicator)
            Spacer(modifier = Modifier.height(2.dp))
            Surface(
              color = NeonEmerald.copy(alpha = 0.13f),
              shape = RoundedCornerShape(999.dp),
              border = BorderStroke(0.85.dp, NeonEmerald.copy(alpha = 0.68f)),
              modifier = Modifier.testTag("connected_status_badge"),
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.5.dp),
              ) {
                Box(
                  contentAlignment = Alignment.Center,
                  modifier = Modifier
                    .size(8.dp)
                    .semantics { contentDescription = cdConnectedIndicator },
                ) {
                  Box(
                    modifier = Modifier
                      .size(8.dp)
                      .clip(CircleShape)
                      .background(
                        Brush.radialGradient(
                          colors = listOf(
                            NeonEmerald.copy(alpha = 0.80f * pulseAlpha.coerceAtLeast(0.45f)),
                            Color.Transparent,
                          ),
                        ),
                      ),
                  )
                  Box(
                    modifier = Modifier
                      .size(4.8.dp)
                      .clip(CircleShape)
                      .background(NeonEmerald),
                  )
                }
                Text(
                  text = stringResource(R.string.header_connected),
                  style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 8.5.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.4.sp,
                  ),
                  color = NeonEmerald,
                  maxLines = 1,
                )
              }
            }
          }

          Text(
            text = cfg.appSubtitleOverride.ifBlank { stringResource(R.string.header_ariyan_last_update) },
            style = MaterialTheme.typography.labelSmall.copy(
              fontSize = 8.5.sp,
              fontWeight = FontWeight.SemiBold,
            ),
            color = if (isVip) RoyalGold else ElectricCyan,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.testTag("header_subtitle_text"),
          )
        }
      }

      Spacer(modifier = Modifier.width(3.dp))

      Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(3.dp),
      ) {
        if (isAdmin) {
          Surface(
            onClick = {
              AppSoundEngine.playButtonClick(context)
              onLoginOrAdminClick()
            },
            enabled = !state.isAdminAuthInProgress,
            shape = RoundedCornerShape(999.dp),
            color = NeonEmerald.copy(alpha = 0.16f),
            border = BorderStroke(
              1.dp,
              NeonEmerald.copy(alpha = 0.78f),
            ),
            modifier = Modifier.testTag("header_login_button"),
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.5.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(3.5.dp),
            ) {
              if (state.isAdminAuthInProgress) {
                CircularProgressIndicator(
                  modifier = Modifier.size(10.dp),
                  strokeWidth = 1.6.dp,
                  color = ElectricCyan,
                )
              } else {
                Icon(
                  imageVector = AppIcons.AdminPanelSettings,
                  contentDescription = stringResource(R.string.cd_admin_panel),
                  tint = NeonEmerald,
                  modifier = Modifier.size(11.dp),
                )
              }
              Text(
                text = stringResource(R.string.header_admin_button),
                style = MaterialTheme.typography.labelSmall.copy(
                  fontSize = 9.sp,
                  fontWeight = FontWeight.Bold,
                ),
                color = NeonEmerald,
                maxLines = 1,
              )
            }
          }
        }

        Box(
          contentAlignment = Alignment.Center,
          modifier = Modifier
            .size(48.dp)
            .clip(CircleShape)
            .clickable {
              AppSoundEngine.playButtonClick(context)
              onVipClick()
            }
            .testTag("vip_button"),
        ) {
          Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
              .size(36.dp)
              .clip(CircleShape)
              .background(
                Brush.verticalGradient(
                  colors = if (isVip) {
                    listOf(RoyalGold.copy(alpha = 0.35f), DeepGoldSurface.copy(alpha = 0.96f))
                  } else {
                    listOf(Color(0xFF281D08), Color(0xFF120E06))
                  },
                ),
                CircleShape,
              )
              .drawBehind {
                val outerR = (size.minDimension / 2f) - 1.4.dp.toPx()
                val innerR = (outerR - 3.6.dp.toPx()).coerceAtLeast(1f)
                if (lightingMultiplier <= 0f) {
                  drawCircle(
                    color = if (isVip) RoyalGold else ChampagneGold.copy(alpha = 0.65f),
                    radius = outerR,
                    style = Stroke(width = 1.7.dp.toPx()),
                  )
                } else {
                  rotate(degrees = rgbAngle, pivot = center) {
                    drawCircle(
                      brush = rgbSweepBrush,
                      radius = outerR,
                      style = Stroke(width = 4.6.dp.toPx()),
                      alpha = ((if (isVip) 0.52f else 0.34f) * lightingMultiplier).coerceIn(0f, 0.85f),
                    )
                    drawCircle(
                      brush = rgbSweepBrush,
                      radius = outerR,
                      style = Stroke(width = 1.9.dp.toPx()),
                    )
                    drawCircle(
                      brush = rgbSweepBrush,
                      radius = innerR,
                      style = Stroke(width = 3.8.dp.toPx()),
                      alpha = (0.28f * lightingMultiplier).coerceIn(0f, 0.72f),
                    )
                  }
                }
              },
          ) {
            Column(
              horizontalAlignment = Alignment.CenterHorizontally,
              verticalArrangement = Arrangement.Center,
            ) {
              Icon(
                imageVector = AppIcons.WorkspacePremium,
                contentDescription = stringResource(R.string.cd_vip),
                tint = if (isVip) ChampagneGold else RoyalGold,
                modifier = Modifier.size(11.5.dp),
              )
              Text(
                text = if (isVip) "PRO" else stringResource(R.string.vip_button),
                style = MaterialTheme.typography.labelSmall.copy(
                  fontSize = 7.5.sp,
                  lineHeight = 8.sp,
                  fontWeight = FontWeight.ExtraBold,
                  letterSpacing = 0.5.sp,
                ),
                color = if (isVip) ChampagneGold else ImperialGoldBright,
                maxLines = 1,
              )
            }
          }
        }

        Surface(
          color = statusColor.copy(alpha = 0.14f),
          shape = RoundedCornerShape(999.dp),
          border = BorderStroke(1.dp, statusColor.copy(alpha = 0.50f)),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.5.dp),
            verticalAlignment = Alignment.CenterVertically,
          ) {
            Box(
              modifier = Modifier
                .size(5.5.dp)
                .alpha(dotAlpha)
                .clip(CircleShape)
                .background(statusColor),
            )
            Spacer(modifier = Modifier.width(4.dp))
            Text(
              text = if (state.elapsedSeconds > 0L && state.isRunningOrInstalling) {
                "$statusLabel · ${formatDuration(state.elapsedSeconds)}"
              } else {
                statusLabel
              },
              style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp, fontWeight = FontWeight.Bold),
              color = statusColor,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
      }
    }
  }
}

@Composable
private fun VipUltraCommandDeck(
  remainingSeconds: Long,
  activeKey: String,
  isRunningOrInstalling: Boolean,
  isInputLocked: Boolean,
  showQuickMacros: Boolean,
  allowFloatingWindow: Boolean,
  vipWingsEnabled: Boolean,
  macro1Label: String,
  macro1Command: String,
  macro2Label: String,
  macro2Command: String,
  neonBrush: Brush,
  onQuickInput: (String) -> Unit,
  onClearConsole: () -> Unit,
  onFloatClick: () -> Unit,
) {
  Surface(
    color = ObsidianGoldGlass,
    shape = RoundedCornerShape(14.dp),
    border = BorderStroke(1.6.dp, neonBrush),
    shadowElevation = 12.dp,
    modifier = Modifier
      .fillMaxWidth()
      .testTag("vip_command_deck"),
  ) {
    Box(modifier = Modifier.fillMaxWidth()) {
      Image(
        painter = painterResource(R.drawable.img_vip_lounge_card_1796487891749),
        contentDescription = null,
        contentScale = ContentScale.Crop,
        modifier = Modifier
          .matchParentSize()
          .alpha(0.32f),
      )
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .background(
            Brush.horizontalGradient(
              colors = listOf(
                RoyalGold.copy(alpha = 0.10f),
                Color.Transparent,
                ElectricCyan.copy(alpha = 0.06f),
              ),
            ),
          )
          .padding(horizontal = 10.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
      ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(4.dp),
          modifier = Modifier.weight(1f),
        ) {
          if (vipWingsEnabled) {
            VipMiniWingFlourish(isLeft = true)
          }
          Icon(
            imageVector = AppIcons.WorkspacePremium,
            contentDescription = null,
            tint = ImperialGoldBright,
            modifier = Modifier.size(16.dp),
          )
          Text(
            text = "VIP ENGINE · $activeKey",
            fontFamily = JetBrainsMonoFamily,
            fontSize = 10.5.sp,
            fontWeight = FontWeight.Bold,
            color = RoyalGold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
          )
          if (vipWingsEnabled) {
            VipMiniWingFlourish(isLeft = false)
          }
        }

        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
          Icon(
            imageVector = AppIcons.Shield,
            contentDescription = null,
            tint = ElectricCyan,
            modifier = Modifier.size(12.dp),
          )
          Surface(
            color = NeonEmerald.copy(alpha = 0.16f),
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(0.8.dp, NeonEmerald.copy(alpha = 0.5f)),
          ) {
            Row(
              modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
              verticalAlignment = Alignment.CenterVertically,
              horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
              Icon(
                imageVector = AppIcons.Timer,
                contentDescription = null,
                tint = NeonEmerald,
                modifier = Modifier.size(11.dp),
              )
              Text(
                text = formatVipCountdown(remainingSeconds),
                fontFamily = JetBrainsMonoFamily,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                color = NeonEmerald,
              )
            }
          }
        }
      }

      if (showQuickMacros) {
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState()),
          horizontalArrangement = Arrangement.spacedBy(6.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          VipMacroPill(
            label = macro1Label.ifBlank { "Input 1" },
            enabled = isRunningOrInstalling && !isInputLocked,
            onClick = { onQuickInput(macro1Command.ifBlank { "1" }) },
          )
          VipMacroPill(
            label = macro2Label.ifBlank { "Input 2" },
            enabled = isRunningOrInstalling && !isInputLocked,
            onClick = { onQuickInput(macro2Command.ifBlank { "2" }) },
          )
          VipMacroPill(
            label = stringResource(R.string.quick_enter),
            icon = AppIcons.KeyboardReturn,
            enabled = isRunningOrInstalling && !isInputLocked,
            onClick = { onQuickInput("") },
          )
          VipMacroPill(
            label = stringResource(R.string.quick_clear),
            icon = AppIcons.CleaningServices,
            enabled = true,
            onClick = onClearConsole,
          )
          if (allowFloatingWindow) {
            VipMacroPill(
              label = stringResource(R.string.floating_window),
              icon = AppIcons.PictureInPictureAlt,
              enabled = true,
              onClick = onFloatClick,
            )
          }
        }
      }
      }
    }
  }
}

@Composable
private fun VipMacroPill(
  label: String,
  icon: androidx.compose.ui.graphics.vector.ImageVector? = null,
  enabled: Boolean,
  onClick: () -> Unit,
) {
  val context = LocalContext.current
  Surface(
    onClick = {
      AppSoundEngine.playButtonClick(context)
      onClick()
    },
    enabled = enabled,
    shape = RoundedCornerShape(999.dp),
    color = if (enabled) RoyalGold.copy(alpha = 0.16f) else RoyalGold.copy(alpha = 0.06f),
    border = BorderStroke(
      1.dp,
      if (enabled) RoyalGold.copy(alpha = 0.55f) else RoyalGold.copy(alpha = 0.2f),
    ),
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(3.dp),
    ) {
      if (icon != null) {
        Icon(
          imageVector = icon,
          contentDescription = null,
          tint = if (enabled) RoyalGold else RoyalGold.copy(alpha = 0.4f),
          modifier = Modifier.size(11.dp),
        )
      }
      Text(
        text = label,
        style = MaterialTheme.typography.labelSmall.copy(
          fontWeight = FontWeight.Bold,
          fontSize = 9.5.sp,
        ),
        color = if (enabled) ImperialGoldBright else RoyalGold.copy(alpha = 0.4f),
      )
    }
  }
}

@Composable
private fun NeonPillActionRow(
  state: PyRunnerUiState,
  isVip: Boolean,
  launchBlocked: Boolean,
  neonBrush: Brush,
  onStart: () -> Unit,
  onStop: () -> Unit,
  onRestart: () -> Unit,
) {
  val context = LocalContext.current
  Row(
    modifier = Modifier.fillMaxWidth(),
    horizontalArrangement = Arrangement.spacedBy(7.dp),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    val startAccent = if (isVip) ImperialGoldBright else NeonEmerald
    val canStart = !state.isRunningOrInstalling && !launchBlocked
    OutlinedButton(
      onClick = {
        AppSoundEngine.playButtonClick(context)
        onStart()
      },
      enabled = canStart,
      modifier = Modifier
        .weight(1f)
        .defaultMinSize(minWidth = 1.dp, minHeight = 42.dp)
        .testTag("start_button"),
      shape = RoundedCornerShape(999.dp),
      contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
      border = if (canStart && isVip) {
        BorderStroke(1.7.dp, neonBrush)
      } else {
        BorderStroke(
          1.4.dp,
          if (canStart) startAccent else startAccent.copy(alpha = 0.28f),
        )
      },
      colors = ButtonDefaults.outlinedButtonColors(
        containerColor = if (canStart) {
          startAccent.copy(alpha = if (isVip) 0.24f else 0.17f)
        } else {
          startAccent.copy(alpha = 0.05f)
        },
        contentColor = startAccent,
        disabledContentColor = startAccent.copy(alpha = 0.45f),
      ),
    ) {
      Icon(
        imageVector = Icons.Default.PlayArrow,
        contentDescription = stringResource(R.string.cd_start),
        modifier = Modifier.size(16.dp),
      )
      Spacer(modifier = Modifier.width(4.dp))
      Text(
        text = stringResource(if (isVip) R.string.vip_start_button else R.string.start_button),
        style = MaterialTheme.typography.labelMedium.copy(fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold),
        maxLines = 1,
      )
    }

    OutlinedButton(
      onClick = {
        AppSoundEngine.playButtonClick(context)
        onStop()
      },
      enabled = state.isRunningOrInstalling,
      modifier = Modifier
        .weight(1f)
        .defaultMinSize(minWidth = 1.dp, minHeight = 42.dp)
        .testTag("stop_button"),
      shape = RoundedCornerShape(999.dp),
      contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
      border = BorderStroke(
        1.4.dp,
        if (state.isRunningOrInstalling) SignalCrimson else SignalCrimson.copy(alpha = 0.28f),
      ),
      colors = ButtonDefaults.outlinedButtonColors(
        containerColor = if (state.isRunningOrInstalling) {
          SignalCrimson.copy(alpha = 0.20f)
        } else {
          SignalCrimson.copy(alpha = 0.05f)
        },
        contentColor = SignalCrimson,
        disabledContentColor = SignalCrimson.copy(alpha = 0.4f),
      ),
    ) {
      Icon(
        imageVector = AppIcons.Stop,
        contentDescription = stringResource(R.string.cd_stop),
        modifier = Modifier.size(16.dp),
      )
      Spacer(modifier = Modifier.width(4.dp))
      Text(
        text = stringResource(R.string.stop_button),
        style = MaterialTheme.typography.labelMedium.copy(fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold),
        maxLines = 1,
      )
    }

    val restartAccent = if (isVip) ChampagneGold else ElectricCyan
    OutlinedButton(
      onClick = {
        AppSoundEngine.playButtonClick(context)
        onRestart()
      },
      enabled = !launchBlocked,
      modifier = Modifier
        .weight(1f)
        .defaultMinSize(minWidth = 1.dp, minHeight = 42.dp)
        .testTag("restart_button"),
      shape = RoundedCornerShape(999.dp),
      contentPadding = PaddingValues(horizontal = 8.dp, vertical = 6.dp),
      border = if (!launchBlocked && isVip) {
        BorderStroke(1.7.dp, neonBrush)
      } else {
        BorderStroke(1.4.dp, if (!launchBlocked) restartAccent else restartAccent.copy(alpha = 0.28f))
      },
      colors = ButtonDefaults.outlinedButtonColors(
        containerColor = if (!launchBlocked) restartAccent.copy(alpha = if (isVip) 0.16f else 0.14f) else restartAccent.copy(alpha = 0.05f),
        contentColor = restartAccent,
        disabledContentColor = restartAccent.copy(alpha = 0.45f),
      ),
    ) {
      Icon(
        imageVector = Icons.Default.Refresh,
        contentDescription = stringResource(R.string.cd_restart),
        modifier = Modifier.size(15.dp),
      )
      Spacer(modifier = Modifier.width(4.dp))
      Text(
        text = stringResource(if (isVip) R.string.vip_restart_button else R.string.restart_button),
        style = MaterialTheme.typography.labelMedium.copy(fontSize = 11.5.sp, fontWeight = FontWeight.ExtraBold),
        maxLines = 1,
      )
    }
  }
}

@Composable
private fun CyberTerminalStage(
  lines: List<TerminalLine>,
  status: RunnerStatus,
  isVip: Boolean,
  terminalFontSizeSp: Int,
  terminalLineSpacing: String,
  showLineNumbers: Boolean,
  terminalWordWrap: Boolean,
  showCopyLogBtn: Boolean,
  confirmDeleteAccount: Boolean,
  autoScrollTerminal: Boolean,
  autoClearTopLogs: Boolean = true,
  allowFloatingWindow: Boolean,
  showDeleteAccountBtn: Boolean,
  lightingMultiplier: Float,
  neonBrush: Brush,
  rgbSweepBrush: Brush,
  rgbAngle: Float,
  imeBottomPx: Int,
  isOverlayVisible: Boolean,
  hasOverlayPermission: Boolean,
  onToggleFloating: () -> Unit,
  onDeleteAccounts: () -> Unit,
  onSaveFourAccounts: (List<Pair<String, String>>) -> Boolean,
  modifier: Modifier = Modifier,
) {
  val context = LocalContext.current
  val listState = rememberLazyListState()
  val hScrollState = rememberScrollState()
  val coroutineScope = rememberCoroutineScope()
  var copiedLogs by remember { mutableStateOf(false) }
  var showDeleteConfirm by remember { mutableStateOf(false) }
  var showAddAccountsDialog by remember { mutableStateOf(false) }

  LaunchedEffect(copiedLogs) {
    if (copiedLogs) {
      kotlinx.coroutines.delay(1800L)
      copiedLogs = false
    }
  }

  if (showDeleteConfirm) {
    AlertDialog(
      onDismissRequest = { showDeleteConfirm = false },
      containerColor = MaterialTheme.colorScheme.surface,
      title = { Text("Delete Account Data?", color = SignalCrimson) },
      text = {
        Text(
          "This deletes accounts.json and accounts.txt from the local app working folder.",
          style = MaterialTheme.typography.bodyMedium,
        )
      },
      confirmButton = {
        Button(
          onClick = {
            showDeleteConfirm = false
            onDeleteAccounts()
          },
          colors = ButtonDefaults.buttonColors(containerColor = SignalCrimson, contentColor = Color.White),
        ) { Text("Delete") }
      },
      dismissButton = {
        TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") }
      },
    )
  }

  if (showAddAccountsDialog) {
    FourAccountsTxtDialog(
      isVip = isVip,
      neonBrush = neonBrush,
      onSave = { pairs ->
        onSaveFourAccounts(pairs)
        showAddAccountsDialog = false
      },
      onDismiss = { showAddAccountsDialog = false },
    )
  }

  val isAtBottom by remember {
    derivedStateOf {
      val info = listState.layoutInfo
      val lastVisible = info.visibleItemsInfo.lastOrNull()
      if (info.totalItemsCount == 0 || lastVisible == null) {
        true
      } else {
        lastVisible.index >= info.totalItemsCount - 1 &&
          (lastVisible.offset + lastVisible.size) <= (info.viewportEndOffset + 12)
      }
    }
  }
  var followTail by remember { mutableStateOf(true) }
  var viewportHeightPx by remember { mutableIntStateOf(0) }

  LaunchedEffect(listState.isScrollInProgress, isAtBottom) {
    if (listState.isScrollInProgress) {
      followTail = isAtBottom
    } else if (isAtBottom) {
      followTail = true
    }
  }

  LaunchedEffect(lines.size <= 1, status == RunnerStatus.INSTALLING, autoScrollTerminal) {
    if (lines.size <= 1 || status == RunnerStatus.INSTALLING) {
      followTail = true
    }
  }

  LaunchedEffect(
    lines.lastOrNull()?.id,
    lines.lastOrNull()?.rawText?.length,
    lines.size,
    imeBottomPx,
    viewportHeightPx,
    autoScrollTerminal,
    followTail,
  ) {
    if (autoScrollTerminal && followTail && lines.isNotEmpty()) {
      listState.scrollToItem(lines.lastIndex, Int.MAX_VALUE)
    }
  }

  Surface(
    modifier = modifier
      .then(
        if (isVip && lightingMultiplier > 0f) {
          Modifier.drawBehind {
            val cr = 16.dp.toPx()
            rotate(degrees = rgbAngle, pivot = center) {
              drawRoundRect(
                brush = rgbSweepBrush,
                cornerRadius = CornerRadius(cr, cr),
                style = Stroke(width = 7.dp.toPx()),
                alpha = (0.26f * lightingMultiplier).coerceIn(0f, 0.58f),
              )
            }
          }
        } else {
          Modifier
        },
      )
      .border(if (isVip) 2.dp else 1.4.dp, neonBrush, RoundedCornerShape(16.dp))
      .testTag("terminal_output"),
    color = Color(0xF0050912),
    shadowElevation = 14.dp,
    shape = RoundedCornerShape(16.dp),
  ) {
    Column(modifier = Modifier.fillMaxSize()) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .background(
            if (isVip) {
              Brush.horizontalGradient(
                colors = listOf(
                  Color(0xFF231907),
                  Color(0xFF171422),
                  Color(0xFF231907),
                ),
              )
            } else {
              Brush.horizontalGradient(
                colors = listOf(
                  Color(0xFF0A1120),
                  Color(0xFF111C33),
                  Color(0xFF0A1120),
                ),
              )
            },
          )
          .padding(start = 10.dp, end = 4.dp, top = 0.dp, bottom = 0.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
      ) {
        Row(
          horizontalArrangement = Arrangement.spacedBy(4.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(SignalCrimson))
          Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(SignalAmber))
          Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(NeonEmerald))
          Spacer(modifier = Modifier.width(4.dp))
          Text(
            text = if (isVip) stringResource(R.string.vip_lighting_console) else "LIVE CONSOLE",
            style = MaterialTheme.typography.labelSmall.copy(
              fontSize = 9.5.sp,
              fontWeight = if (isVip) FontWeight.ExtraBold else FontWeight.Medium,
            ),
            color = if (isVip) ImperialGoldBright else MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
          Text(
            text = if (status == RunnerStatus.RUNNING) "ONLINE" else status.name,
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.5.sp, fontWeight = FontWeight.Bold),
            color = if (status == RunnerStatus.RUNNING) NeonEmerald else if (isVip) RoyalGold else ElectricCyan,
          )
          if (showCopyLogBtn && lines.isNotEmpty()) {
            IconButton(
              onClick = {
                AppSoundEngine.playButtonClick(context)
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val joined = lines.joinToString("\n") { it.rawText }
                cm?.setPrimaryClip(ClipData.newPlainText("Console Output", joined))
                copiedLogs = true
              },
              modifier = Modifier
                .size(48.dp)
                .testTag("copy_console_button"),
            ) {
              Icon(
                imageVector = if (copiedLogs) Icons.Default.Check else AppIcons.ContentCopy,
                contentDescription = "Copy console output",
                tint = if (copiedLogs) NeonEmerald else ElectricCyan,
                modifier = Modifier.size(15.dp),
              )
            }
          }
          IconButton(
            onClick = {
              AppSoundEngine.playButtonClick(context)
              showAddAccountsDialog = true
            },
            modifier = Modifier
              .size(48.dp)
              .testTag("add_accounts_button"),
          ) {
            Icon(
              imageVector = Icons.Default.Add,
              contentDescription = stringResource(R.string.cd_add_accounts),
              tint = if (isVip) RoyalGold else ElectricCyan,
              modifier = Modifier.size(18.dp),
            )
          }
          if (showDeleteAccountBtn) {
            IconButton(
              onClick = {
                AppSoundEngine.playButtonClick(context)
                if (confirmDeleteAccount) showDeleteConfirm = true else onDeleteAccounts()
              },
              modifier = Modifier
                .size(48.dp)
                .testTag("delete_account_button"),
            ) {
              Icon(
                imageVector = AppIcons.PersonRemove,
                contentDescription = stringResource(R.string.cd_delete_account),
                tint = SignalCrimson,
                modifier = Modifier.size(16.dp),
              )
            }
          }
        }
      }

      Box(
        modifier = Modifier
          .fillMaxWidth()
          .height(if (isVip) 1.6.dp else 1.dp)
          .background(neonBrush),
      )

      AnimatedVisibility(visible = status == RunnerStatus.INSTALLING) {
        val syncTransition = rememberInfiniteTransition(label = "terminalRamSync")
        val sweepOffset by syncTransition.animateFloat(
          initialValue = 0f,
          targetValue = 1f,
          animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1200, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
          ),
          label = "ramSyncSweep",
        )
        val dotAlpha by syncTransition.animateFloat(
          initialValue = 0.35f,
          targetValue = 1f,
          animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 550, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
          ),
          label = "ramSyncDot",
        )
        val accentColor = if (isVip) RoyalGold else ElectricCyan
        Column(
          modifier = Modifier
            .fillMaxWidth()
            .background(accentColor.copy(alpha = 0.09f)),
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .padding(horizontal = 10.dp, vertical = 5.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Box(
              modifier = Modifier
                .size(6.dp)
                .clip(CircleShape)
                .alpha(dotAlpha)
                .background(accentColor),
            )
            Text(
              text = if (isVip) "BOOTING VIP SHIELD · RAM SYNC ACTIVE…" else "SYNCING CLOUD RUNTIME IN RAM…",
              fontFamily = JetBrainsMonoFamily,
              fontSize = 9.5.sp,
              fontWeight = FontWeight.Bold,
              color = accentColor,
            )
          }
          Box(
            modifier = Modifier
              .fillMaxWidth()
              .height(2.dp)
              .background(accentColor.copy(alpha = 0.16f)),
          ) {
            Box(
              modifier = Modifier
                .fillMaxSize()
                .drawBehind {
                  val beamW = size.width * 0.35f
                  val x = -beamW + (size.width + beamW) * sweepOffset
                  drawRect(
                    brush = Brush.horizontalGradient(
                      colors = listOf(Color.Transparent, accentColor, Color.Transparent),
                      startX = x,
                      endX = x + beamW,
                    ),
                  )
                },
            )
          }
        }
      }

      BoxWithConstraints(
        modifier = Modifier
          .weight(1f)
          .fillMaxWidth()
          .background(
            Brush.verticalGradient(
              colors = listOf(
                Color(0xFF060A13),
                Color(0xFF070C17),
                Color(0xFF050810),
              ),
            ),
          )
          .then(
            if (isVip && lightingMultiplier > 0f) {
              Modifier
                .background(
                  Brush.radialGradient(
                    colors = listOf(RoyalGold.copy(alpha = (0.08f * lightingMultiplier).coerceIn(0f, 0.22f)), Color.Transparent),
                    center = Offset(120f, 120f),
                    radius = 480f,
                  ),
                )
                .background(
                  Brush.radialGradient(
                    colors = listOf(ElectricCyan.copy(alpha = (0.07f * lightingMultiplier).coerceIn(0f, 0.2f)), Color.Transparent),
                    center = Offset(900f, 900f),
                    radius = 520f,
                  ),
                )
            } else {
              Modifier
            },
          ),
      ) {
        val viewportWidth = maxWidth - 22.dp
        val safeFontSp = terminalFontSizeSp.coerceIn(8, 16)
        val (spacingDp, lineHeightBoost) = when (terminalLineSpacing.uppercase()) {
          "COMPACT" -> 0.dp to 1
          "RELAXED" -> 3.dp to 5
          else -> 0.dp to 2
        }
        val terminalTextStyle = remember(safeFontSp, lineHeightBoost) {
          TextStyle(
            fontFamily = TerminalMonoFamily,
            fontSize = safeFontSp.sp,
            lineHeight = (safeFontSp + lineHeightBoost).sp,
            letterSpacing = 0.sp,
            fontFeatureSettings = "tnum",
            platformStyle = PlatformTextStyle(includeFontPadding = false),
          )
        }
        Image(
          painter = painterResource(R.drawable.img_a9x_emblem),
          contentDescription = null,
          contentScale = ContentScale.Fit,
          modifier = Modifier
            .align(Alignment.Center)
            .fillMaxWidth(0.76f)
            .alpha(if (isVip) 0.085f else 0.055f),
        )
        LazyColumn(
          state = listState,
          modifier = Modifier
            .fillMaxSize()
            .onSizeChanged { viewportHeightPx = it.height }
            .then(
              if (autoClearTopLogs && listState.canScrollBackward) {
                Modifier
                  .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
                  .drawWithContent {
                    drawContent()
                    drawRect(
                      brush = Brush.verticalGradient(
                        0.0f to Color.Transparent,
                        0.09f to Color.Black,
                        1.0f to Color.Black,
                      ),
                      blendMode = BlendMode.DstIn,
                    )
                  }
              } else {
                Modifier
              },
            )
            .then(if (terminalWordWrap) Modifier else Modifier.horizontalScroll(hScrollState))
            .padding(horizontal = 8.dp, vertical = 6.dp),
          verticalArrangement = Arrangement.spacedBy(spacingDp),
        ) {
          itemsIndexed(items = lines, key = { _, line -> line.id }) { index, line ->
            val cleanLine = remember(line.rawText) {
              line.rawText.replace(Regex("\u001B\\[[0-9;?]*[A-Za-z]"), "").trimStart()
            }
            val statusAccent = when {
              cleanLine.startsWith("[OK]") || cleanLine.startsWith("[✔]") || cleanLine.startsWith("[SUCCESS]") -> NeonEmerald
              cleanLine.startsWith("[!]") || cleanLine.startsWith("[ERROR]") || cleanLine.startsWith("[FAIL]") -> SignalCrimson
              cleanLine.startsWith("[*]") || cleanLine.startsWith("[↻]") || cleanLine.startsWith("[INFO]") -> ElectricCyan
              cleanLine.startsWith("$ ") || cleanLine.startsWith("› ") -> if (isVip) RoyalGold else ElectricCyan
              else -> null
            }
            Row(
              verticalAlignment = Alignment.Top,
              modifier = Modifier
                .then(
                  if (statusAccent != null) {
                    Modifier
                      .clip(RoundedCornerShape(4.dp))
                      .background(statusAccent.copy(alpha = 0.055f))
                      .drawBehind {
                        val barW = 2.2.dp.toPx()
                        val vPad = 2.dp.toPx()
                        drawRoundRect(
                          color = statusAccent.copy(alpha = 0.85f),
                          topLeft = Offset(2.dp.toPx(), vPad),
                          size = Size(barW, (size.height - vPad * 2f).coerceAtLeast(barW)),
                          cornerRadius = CornerRadius(barW, barW),
                        )
                      }
                      .padding(start = 8.dp, end = 4.dp, top = 1.dp, bottom = 1.dp)
                  } else {
                    Modifier.padding(start = 8.dp, end = 4.dp)
                  },
                ),
            ) {
              if (showLineNumbers) {
                Surface(
                  color = ElectricCyan.copy(alpha = 0.07f),
                  shape = RoundedCornerShape(4.dp),
                  modifier = Modifier.padding(end = 6.dp),
                ) {
                  Text(
                    text = "%03d".format(index + 1),
                    style = terminalTextStyle.copy(
                      fontSize = (safeFontSp - 1).coerceAtLeast(7).sp,
                    ),
                    color = ElectricCyan.copy(alpha = 0.55f),
                    modifier = Modifier.padding(horizontal = 4.dp),
                  )
                }
              }
              Text(
                text = line.annotated,
                style = terminalTextStyle,
                softWrap = terminalWordWrap,
                color = Color(0xFFF1F5F9),
                modifier = if (terminalWordWrap) Modifier.fillMaxWidth() else Modifier.widthIn(min = viewportWidth),
              )
            }
          }
        }

        if ((!followTail || !isAtBottom) && lines.isNotEmpty()) {
          SmallFloatingActionButton(
            onClick = {
              AppSoundEngine.playButtonClick(context)
              followTail = true
              coroutineScope.launch {
                listState.scrollToItem(lines.lastIndex, Int.MAX_VALUE)
              }
            },
            modifier = Modifier
              .align(Alignment.BottomEnd)
              .padding(end = if (allowFloatingWindow) 62.dp else 8.dp, bottom = 8.dp),
            containerColor = if (isVip) DeepGoldSurface else MaterialTheme.colorScheme.primaryContainer,
            contentColor = if (isVip) RoyalGold else ElectricCyan,
          ) {
            Icon(
              imageVector = AppIcons.ArrowDownward,
              contentDescription = stringResource(R.string.cd_scroll_bottom),
            )
          }
        }

        if (allowFloatingWindow) {
          FixedCornerFloatLauncher(
            isVip = isVip,
            isOverlayVisible = isOverlayVisible,
            hasOverlayPermission = hasOverlayPermission,
            rgbSweepBrush = rgbSweepBrush,
            rgbAngle = rgbAngle,
            onClick = {
              AppSoundEngine.playButtonClick(context)
              onToggleFloating()
            },
            runnerStatus = status,
            modifier = Modifier
              .align(Alignment.BottomEnd)
              .padding(end = 10.dp, bottom = 10.dp),
          )
        }
      }
    }
  }
}

@Composable
private fun CyberCommandDock(
  value: String,
  isRunningOrInstalling: Boolean,
  isVip: Boolean,
  isInputLocked: Boolean,
  neonBrush: Brush,
  onValueChange: (String) -> Unit,
  onSend: () -> Unit,
) {
  val context = LocalContext.current
  var isFocused by remember { mutableStateOf(false) }

  Surface(
    color = if (isVip) ObsidianGoldGlass else ObsidianFrost,
    shape = RoundedCornerShape(14.dp),
    shadowElevation = 8.dp,
    border = when {
      isInputLocked -> BorderStroke(1.1.dp, SignalAmber.copy(alpha = 0.65f))
      isFocused || isVip -> BorderStroke(1.7.dp, neonBrush)
      else -> BorderStroke(1.1.dp, MaterialTheme.colorScheme.outline)
    },
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .background(
          Brush.verticalGradient(
            colors = if (isVip) {
              listOf(RoyalGold.copy(alpha = 0.09f), Color.Transparent)
            } else {
              listOf(GlassTopSpecular.copy(alpha = 0.06f), Color.Transparent)
            },
          ),
        )
        .padding(start = 11.dp, end = 4.dp, top = 2.dp, bottom = 2.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      if (isInputLocked) {
        Icon(
          imageVector = Icons.Default.Lock,
          contentDescription = null,
          tint = SignalAmber,
          modifier = Modifier.size(14.dp),
        )
      } else {
        Text(
          text = if (isRunningOrInstalling) "›" else "$",
          fontFamily = TerminalMonoFamily,
          fontWeight = FontWeight.ExtraBold,
          fontSize = 15.sp,
          color = if (isVip) ChampagneGold else if (isRunningOrInstalling) ElectricCyan else NeonEmerald,
        )
      }
      Spacer(modifier = Modifier.width(7.dp))

      Box(
        modifier = Modifier.weight(1f),
        contentAlignment = Alignment.CenterStart,
      ) {
        if (value.isEmpty() || isInputLocked) {
          Text(
            text = stringResource(if (isInputLocked) R.string.terminal_locked_hint else R.string.command_hint),
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.5.sp),
            color = if (isInputLocked) SignalAmber else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
          )
        }
        if (!isInputLocked) {
          BasicTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            textStyle = TextStyle(
              fontFamily = TerminalMonoFamily,
              fontSize = 12.5.sp,
              color = MaterialTheme.colorScheme.onSurface,
            ),
            cursorBrush = SolidColor(if (isVip) RoyalGold else ElectricCyan),
            keyboardOptions = KeyboardOptions(
              keyboardType = KeyboardType.Ascii,
              imeAction = ImeAction.Send,
            ),
            keyboardActions = KeyboardActions(onSend = { onSend() }),
            modifier = Modifier
              .fillMaxWidth()
              .onFocusChanged { isFocused = it.isFocused }
              .testTag("command_input"),
          )
        }
      }

      Spacer(modifier = Modifier.width(4.dp))

      Box(
        contentAlignment = Alignment.Center,
        modifier = Modifier
          .size(48.dp)
          .clip(CircleShape)
          .clickable(enabled = !isInputLocked) {
            AppSoundEngine.playButtonClick(context)
            onSend()
          }
          .testTag("send_button"),
      ) {
        Box(
          contentAlignment = Alignment.Center,
          modifier = Modifier
            .size(36.dp)
            .clip(CircleShape)
            .background(
              when {
                isInputLocked -> SolidColor(MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                isVip -> Brush.linearGradient(listOf(ChampagneGold, RoyalGold, RoyalAmber))
                else -> Brush.linearGradient(listOf(ElectricCyan, NeonEmerald))
              },
              CircleShape,
            ),
        ) {
          Icon(
            imageVector = Icons.AutoMirrored.Filled.Send,
            contentDescription = stringResource(R.string.cd_send),
            tint = when {
              isInputLocked -> MaterialTheme.colorScheme.onSurfaceVariant
              isVip -> OnRoyalGold
              else -> MaterialTheme.colorScheme.onPrimary
            },
            modifier = Modifier.size(16.dp),
          )
        }
      }
    }
  }
}

@Composable
private fun PremiumUpdateDialog(
  updateUrl: String,
  customTitle: String = "",
  allowDismiss: Boolean = true,
  neonEdgeBrush: Brush,
  onOpenLink: () -> Unit,
  onDismiss: () -> Unit,
) {
  val context = LocalContext.current
  var copied by remember(updateUrl) { mutableStateOf(false) }

  Dialog(
    onDismissRequest = { if (allowDismiss) onDismiss() },
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Surface(
      shape = RoundedCornerShape(24.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.8.dp, neonEdgeBrush),
      tonalElevation = 12.dp,
      shadowElevation = 24.dp,
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 20.dp)
        .widthIn(max = 420.dp)
        .testTag("premium_update_dialog"),
    ) {
      Box(
        modifier = Modifier
          .fillMaxWidth()
          .background(
            Brush.verticalGradient(
              colors = listOf(
                ElectricCyan.copy(alpha = 0.14f),
                CyberViolet.copy(alpha = 0.08f),
                Color.Transparent,
              ),
            ),
          )
          .padding(horizontal = 20.dp, vertical = 22.dp),
      ) {
        Column(
          modifier = Modifier.fillMaxWidth(),
          horizontalAlignment = Alignment.CenterHorizontally,
        ) {
          Box(
            modifier = Modifier
              .size(64.dp)
              .clip(CircleShape)
              .background(
                Brush.linearGradient(
                  colors = listOf(
                    ElectricCyan.copy(alpha = 0.24f),
                    NeonEmerald.copy(alpha = 0.22f),
                  ),
                ),
              )
              .border(1.5.dp, neonEdgeBrush, CircleShape),
            contentAlignment = Alignment.Center,
          ) {
            Icon(
              imageVector = AppIcons.RocketLaunch,
              contentDescription = null,
              tint = ElectricCyan,
              modifier = Modifier.size(30.dp),
            )
          }

          Spacer(modifier = Modifier.height(12.dp))

          Surface(
            color = SignalAmber.copy(alpha = 0.16f),
            shape = RoundedCornerShape(999.dp),
            border = BorderStroke(1.dp, SignalAmber.copy(alpha = 0.45f)),
          ) {
            Text(
              text = stringResource(R.string.update_badge),
              style = MaterialTheme.typography.labelSmall,
              color = SignalAmber,
              modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )
          }

          Spacer(modifier = Modifier.height(10.dp))

          Text(
            text = customTitle.ifBlank { stringResource(R.string.update_title) },
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.Center,
          )

          Spacer(modifier = Modifier.height(8.dp))

          Text(
            text = stringResource(R.string.update_message),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
          )

          Spacer(modifier = Modifier.height(16.dp))

          Surface(
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.dp, ElectricCyan.copy(alpha = 0.35f)),
            modifier = Modifier
              .fillMaxWidth()
              .clickable(onClick = onOpenLink),
          ) {
            Column(
              modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                Icon(
                  imageVector = AppIcons.Link,
                  contentDescription = null,
                  tint = NeonEmerald,
                  modifier = Modifier.size(15.dp),
                )
                Text(
                  text = if (copied) {
                    stringResource(R.string.update_link_copied)
                  } else {
                    stringResource(R.string.update_link_label)
                  },
                  style = MaterialTheme.typography.labelSmall,
                  color = if (copied) NeonEmerald else ElectricCyan,
                )
              }

              Spacer(modifier = Modifier.height(4.dp))

              Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = updateUrl,
                  fontFamily = JetBrainsMonoFamily,
                  fontSize = 11.5.sp,
                  color = MaterialTheme.colorScheme.onSurface,
                  maxLines = 2,
                  overflow = TextOverflow.Ellipsis,
                  modifier = Modifier.weight(1f),
                )
                IconButton(
                  onClick = {
                    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("Update Link", updateUrl))
                    copied = true
                  },
                  modifier = Modifier.size(40.dp),
                ) {
                  Icon(
                    imageVector = if (copied) Icons.Default.Check else AppIcons.ContentCopy,
                    contentDescription = stringResource(R.string.cd_copy_link),
                    tint = if (copied) NeonEmerald else ElectricCyan,
                    modifier = Modifier.size(18.dp),
                  )
                }
              }
            }
          }

          Spacer(modifier = Modifier.height(18.dp))

          Button(
            onClick = onOpenLink,
            shape = RoundedCornerShape(999.dp),
            colors = ButtonDefaults.buttonColors(
              containerColor = ElectricCyan,
              contentColor = MaterialTheme.colorScheme.onPrimary,
            ),
            contentPadding = PaddingValues(vertical = 12.dp, horizontal = 16.dp),
            modifier = Modifier
              .fillMaxWidth()
              .height(48.dp)
              .testTag("join_telegram_button"),
          ) {
            Icon(
              imageVector = AppIcons.OpenInNew,
              contentDescription = null,
              modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
              text = stringResource(R.string.update_join_telegram),
              style = MaterialTheme.typography.labelLarge,
            )
          }

          if (allowDismiss) {
            Spacer(modifier = Modifier.height(6.dp))

            TextButton(
              onClick = onDismiss,
              modifier = Modifier
                .fillMaxWidth()
                .testTag("dismiss_update_button"),
            ) {
              Text(
                text = stringResource(R.string.update_close),
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
              )
            }
          }
        }
      }
    }
  }
}

@Composable
private fun FourAccountsTxtDialog(
  isVip: Boolean,
  neonBrush: Brush,
  onSave: (List<Pair<String, String>>) -> Unit,
  onDismiss: () -> Unit,
) {
  var id1 by remember { mutableStateOf("") }
  var pass1 by remember { mutableStateOf("") }
  var id2 by remember { mutableStateOf("") }
  var pass2 by remember { mutableStateOf("") }
  var id3 by remember { mutableStateOf("") }
  var pass3 by remember { mutableStateOf("") }
  var id4 by remember { mutableStateOf("") }
  var pass4 by remember { mutableStateOf("") }

  val accentColor = if (isVip) RoyalGold else ElectricCyan
  val pairs = listOf(
    id1 to pass1,
    id2 to pass2,
    id3 to pass3,
    id4 to pass4,
  )
  val hasAnyInput = pairs.any { (id, pass) -> id.isNotBlank() || pass.isNotBlank() }

  Dialog(
    onDismissRequest = onDismiss,
    properties = DialogProperties(usePlatformDefaultWidth = false),
  ) {
    Surface(
      shape = RoundedCornerShape(22.dp),
      color = MaterialTheme.colorScheme.surface,
      border = BorderStroke(1.6.dp, neonBrush),
      tonalElevation = 12.dp,
      shadowElevation = 24.dp,
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 16.dp)
        .widthIn(max = 460.dp)
        .testTag("four_accounts_dialog"),
    ) {
      Column(
        modifier = Modifier
          .fillMaxWidth()
          .verticalScroll(rememberScrollState())
          .padding(horizontal = 18.dp, vertical = 18.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
      ) {
        Surface(
          color = accentColor.copy(alpha = 0.14f),
          shape = RoundedCornerShape(999.dp),
          border = BorderStroke(1.dp, accentColor.copy(alpha = 0.45f)),
        ) {
          Text(
            text = stringResource(R.string.accounts_dialog_badge),
            style = MaterialTheme.typography.labelSmall,
            color = accentColor,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
          )
        }

        Text(
          text = stringResource(R.string.accounts_dialog_title),
          style = MaterialTheme.typography.titleLarge,
          color = MaterialTheme.colorScheme.onSurface,
        )

        Text(
          text = stringResource(R.string.accounts_dialog_subtitle),
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        val fieldColors = OutlinedTextFieldDefaults.colors(
          focusedBorderColor = accentColor,
          unfocusedBorderColor = MaterialTheme.colorScheme.outline,
          focusedLabelColor = accentColor,
          cursorColor = accentColor,
        )

        @Composable
        fun AccountRow(
          index: Int,
          idValue: String,
          onIdChange: (String) -> Unit,
          passValue: String,
          onPassChange: (String) -> Unit,
        ) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            OutlinedTextField(
              value = idValue,
              onValueChange = onIdChange,
              singleLine = true,
              label = { Text(stringResource(R.string.accounts_dialog_id_label, index)) },
              colors = fieldColors,
              keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                imeAction = ImeAction.Next,
              ),
              modifier = Modifier
                .weight(1f)
                .testTag("account_id_$index"),
            )
            OutlinedTextField(
              value = passValue,
              onValueChange = onPassChange,
              singleLine = true,
              label = { Text(stringResource(R.string.accounts_dialog_pass_label, index)) },
              colors = fieldColors,
              keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                imeAction = if (index == 4) ImeAction.Done else ImeAction.Next,
              ),
              modifier = Modifier
                .weight(1f)
                .testTag("account_pass_$index"),
            )
          }
        }

        AccountRow(1, id1, { id1 = it }, pass1, { pass1 = it })
        AccountRow(2, id2, { id2 = it }, pass2, { pass2 = it })
        AccountRow(3, id3, { id3 = it }, pass3, { pass3 = it })
        AccountRow(4, id4, { id4 = it }, pass4, { pass4 = it })

        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          OutlinedButton(
            onClick = {
              id1 = ""; pass1 = ""
              id2 = ""; pass2 = ""
              id3 = ""; pass3 = ""
              id4 = ""; pass4 = ""
            },
            modifier = Modifier
              .weight(1f)
              .height(48.dp)
              .testTag("clear_accounts_txt_button"),
          ) {
            Text(stringResource(R.string.accounts_dialog_clear))
          }

          Button(
            onClick = { onSave(pairs) },
            enabled = hasAnyInput,
            colors = ButtonDefaults.buttonColors(
              containerColor = accentColor,
              contentColor = if (isVip) OnRoyalGold else MaterialTheme.colorScheme.onPrimary,
            ),
            modifier = Modifier
              .weight(1.6f)
              .height(48.dp)
              .testTag("save_accounts_txt_button"),
          ) {
            Text(stringResource(R.string.accounts_dialog_save))
          }
        }

        TextButton(
          onClick = onDismiss,
          modifier = Modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 48.dp)
            .testTag("close_accounts_txt_button"),
        ) {
          Text(
            text = stringResource(R.string.vip_close_button),
            color = MaterialTheme.colorScheme.onSurfaceVariant,
          )
        }
      }
    }
  }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
  is Activity -> this
  is ContextWrapper -> baseContext.findActivity()
  else -> null
}

private fun formatDuration(totalSeconds: Long): String {
  val hours = totalSeconds / 3600L
  val minutes = (totalSeconds % 3600L) / 60L
  val seconds = totalSeconds % 60L
  return if (hours > 0L) {
    "%02d:%02d:%02d".format(hours, minutes, seconds)
  } else {
    "%02d:%02d".format(minutes, seconds)
  }
}
