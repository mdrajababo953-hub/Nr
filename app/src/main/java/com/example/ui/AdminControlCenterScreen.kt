package com.example.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.firebase.AdminLockoutRecord
import com.example.firebase.AppUserRecord
import com.example.firebase.BlockedDeviceRecord
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.TamperAlertRecord
import com.example.firebase.VercelAdminSecrets
import com.example.firebase.VipAccessState
import com.example.firebase.VipFreePostRecord
import com.example.firebase.VipKeyRecord
import com.example.ui.theme.AdminAmber
import com.example.ui.theme.AdminBadgePill
import com.example.ui.theme.AdminBorderSubtle
import com.example.ui.theme.AdminCanvasDeep
import com.example.ui.theme.AdminCanvasMid
import com.example.ui.theme.AdminCobalt
import com.example.ui.theme.AdminEmeraldOk
import com.example.ui.theme.AdminHeaderSurface
import com.example.ui.theme.AdminIndigo
import com.example.ui.theme.AdminOnTeal
import com.example.ui.theme.AdminRoseAlert
import com.example.ui.theme.AdminSurfaceCard
import com.example.ui.theme.AdminTeal
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.TextMuted

private data class AdminTabItem(
  val title: String,
  val icon: ImageVector,
  val accent: Color,
)

@Composable
internal fun AdminControlCenterScreen(
  vipState: VipAccessState,
  adminUsers: List<AppUserRecord>,
  usersLastSyncedMs: Long,
  adminKeys: List<VipKeyRecord>,
  adminBlockedDevices: List<BlockedDeviceRecord>,
  adminLockouts: List<AdminLockoutRecord>,
  adminTamperAlerts: List<TamperAlertRecord>,
  globalConfig: GlobalAppConfigRecord,
  vipFreePost: VipFreePostRecord,
  isAdminSyncing: Boolean,
  adminNotice: String?,
  isPasswordChanging: Boolean,
  passwordChangeError: String?,
  passwordChangeSuccess: String?,
  vercelAdminSecrets: VercelAdminSecrets,
  vercelVerifyInProgress: Boolean,
  vercelVerifyMessage: String?,
  vercelVerifyOk: Boolean?,
  currentSigningCertSha256: String,
  pyLockState: PyLockToolState,
  @Suppress("UNUSED_PARAMETER") rgbSweepBrush: Brush,
  onClearNotice: () -> Unit,
  onClearPasswordMessages: () -> Unit,
  onChangeOnlinePassword: (currentPassword: String, newPassword: String, confirmPassword: String) -> Unit,
  onVerifyVercelEndpoint: (rawUrl: String, hmacSecret: String, requestPass: String, adminSecret: String, masterKey: String) -> Unit,
  onSaveVercelDraft: (rawUrl: String, hmacSecret: String, requestPass: String, adminSecret: String, masterKey: String, usingBuiltinPassport: Boolean) -> Unit,
  onResetVercelToBuiltinPassport: (currentUrl: String) -> Unit,
  onClearVercelVerifyMessages: () -> Unit,
  onPinCurrentApkSignature: () -> Unit,
  onClearPinnedSignatures: () -> Unit,
  onPickPyLockUri: (android.net.Uri) -> Unit,
  onEncryptPyLockScript: (mode: PyLockPasswordMode, customPassword: String, keepExactName: Boolean, validityDays: Int) -> Unit,
  onUnlockLockedFile: (mode: PyLockPasswordMode, customPassword: String) -> Unit,
  onDirectDownloadPyLock: ((String, String) -> Unit) -> Unit,
  onClearPyLockTool: () -> Unit,
  onClearPyLockMessages: () -> Unit,
  onSignOutAdmin: () -> Unit,
  onRefreshKeys: () -> Unit,
  onForceSyncUsers: () -> Unit,
  onCreateKey: (customKey: String, keyPrefix: String, totalHours: Int, maxUsers: Int, note: String) -> Unit,
  onBulkCreateKeys: (count: Int, keyPrefix: String, totalHours: Int, maxUsers: Int, note: String) -> Unit,
  onToggleKey: (keyId: String, active: Boolean) -> Unit,
  onExtendKeyHours: (keyId: String, extraHours: Int) -> Unit,
  onIncreaseKeySlots: (keyId: String, extraSlots: Int) -> Unit,
  onDeleteKey: (keyId: String) -> Unit,
  onRevokeVipKey: (keyId: String) -> Unit,
  onShowNotice: (String) -> Unit,
  onPublishVipFreePost: (enabled: Boolean, title: String, content: String, linkUrl: String) -> Unit,
  onBlockDevice: (deviceId: String, deviceName: String, reason: String) -> Unit,
  onUnblockDevice: (deviceId: String, deviceName: String) -> Unit,
  onUnlockAdminLockout: (deviceId: String, deviceName: String) -> Unit,
  onMarkTamperAlertRead: (String) -> Unit,
  onDeleteTamperAlert: (String) -> Unit,
  onUpdateGlobalConfig: (GlobalAppConfigRecord) -> Unit,
  onResetGlobalConfig: () -> Unit,
  onBack: () -> Unit,
) {
  BackHandler(onBack = onBack)

  val context = LocalContext.current
  var selectedTab by remember { mutableIntStateOf(0) }
  val lockedCount = remember(adminLockouts) { adminLockouts.count { it.locked } }
  val unreadAlertsCount = remember(adminTamperAlerts) { adminTamperAlerts.count { !it.read } }
  val totalAlertBadge = lockedCount + unreadAlertsCount
  val openKeysCount = remember(adminKeys) { adminKeys.count { it.active && !it.isSlotsExhausted } }
  val messagingTitle = stringResource(R.string.admin_tab_messaging)
  val studioTitle = stringResource(R.string.admin_tab_customization)
  val usersTitle = stringResource(R.string.admin_tab_users)
  val fileLockTitle = stringResource(R.string.admin_tab_file_lock)

  val tabs = remember(adminUsers.size, adminKeys.size, totalAlertBadge, messagingTitle, studioTitle, usersTitle, fileLockTitle) {
    listOf(
      AdminTabItem("Command Deck", AppIcons.Dashboard, AdminTeal),
      AdminTabItem(messagingTitle, AppIcons.Campaign, AdminCobalt),
      AdminTabItem(studioTitle, AppIcons.Palette, AdminAmber),
      AdminTabItem("VIP Keys (${adminKeys.size})", AppIcons.Key, AdminEmeraldOk),
      AdminTabItem("Free Post", AppIcons.Star, AdminAmber),
      AdminTabItem(
        if (totalAlertBadge > 0) "$usersTitle (${adminUsers.size} · $totalAlertBadge!)" else "$usersTitle (${adminUsers.size})",
        AppIcons.People,
        if (totalAlertBadge > 0) AdminRoseAlert else AdminTeal,
      ),
      AdminTabItem(fileLockTitle, Icons.Default.Lock, AdminAmber),
      AdminTabItem("Security", AppIcons.Shield, AdminCobalt),
    )
  }

  Scaffold(
    modifier = Modifier
      .fillMaxSize()
      .testTag("admin_control_screen"),
    containerColor = AdminCanvasDeep,
    contentWindowInsets = WindowInsets.safeDrawing,
  ) { innerPadding ->
    Box(modifier = Modifier.fillMaxSize()) {
      Box(
        modifier = Modifier
          .fillMaxSize()
          .drawWithCache {
            val baseBrush = Brush.verticalGradient(
              colors = listOf(AdminCanvasDeep, AdminCanvasMid, AdminCanvasDeep),
            )
            val topGlowBrush = Brush.radialGradient(
              colors = listOf(
                AdminIndigo.copy(alpha = 0.18f),
                AdminTeal.copy(alpha = 0.08f),
                Color.Transparent,
              ),
              center = Offset(160f, 180f),
              radius = 960f,
            )
            val bottomGlowBrush = Brush.radialGradient(
              colors = listOf(
                AdminAmber.copy(alpha = 0.08f),
                AdminIndigo.copy(alpha = 0.09f),
                Color.Transparent,
              ),
              center = Offset(size.width * 0.85f, size.height * 0.85f),
              radius = 1040f,
            )
            val gridStep = 48.dp.toPx()
            val vGridColor = AdminIndigo.copy(alpha = 0.06f)
            val hGridColor = AdminTeal.copy(alpha = 0.045f)
            val ringColor1 = AdminCobalt.copy(alpha = 0.09f)
            val ringColor2 = AdminTeal.copy(alpha = 0.06f)
            val stroke1 = Stroke(width = 1.1.dp.toPx())
            val stroke2 = Stroke(width = 0.9.dp.toPx())
            onDrawBehind {
              drawRect(baseBrush)
              drawRect(topGlowBrush)
              drawRect(bottomGlowBrush)
              var x = gridStep * 0.5f
              while (x < size.width) {
                drawLine(vGridColor, Offset(x, 0f), Offset(x, size.height), strokeWidth = 1f)
                x += gridStep
              }
              var y = gridStep * 0.5f
              while (y < size.height) {
                drawLine(hGridColor, Offset(0f, y), Offset(size.width, y), strokeWidth = 1f)
                y += gridStep
              }
              val ringCenter = Offset(size.width * 0.5f, size.height * 0.22f)
              drawCircle(ringColor1, radius = size.minDimension * 0.4f, center = ringCenter, style = stroke1)
              drawCircle(ringColor2, radius = size.minDimension * 0.55f, center = ringCenter, style = stroke2)
            }
          },
      )

      Box(
        modifier = Modifier
          .fillMaxSize()
          .padding(innerPadding),
      ) {
        Column(
          modifier = Modifier
            .fillMaxSize()
            .widthIn(max = 860.dp)
            .align(Alignment.TopCenter)
            .padding(horizontal = 12.dp, vertical = 10.dp),
          verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
          Surface(
            color = AdminHeaderSurface.copy(alpha = 0.94f),
            shape = RoundedCornerShape(20.dp),
            border = BorderStroke(
              1.4.dp,
              Brush.horizontalGradient(listOf(AdminIndigo, AdminTeal, AdminAmber)),
            ),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 8.dp),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.weight(1f),
              ) {
                IconButton(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    onBack()
                  },
                  modifier = Modifier
                    .size(48.dp)
                    .testTag("admin_back_button"),
                ) {
                  Icon(
                    imageVector = AppIcons.ArrowBack,
                    contentDescription = "Back to terminal",
                    tint = AdminTeal,
                    modifier = Modifier.size(22.dp),
                  )
                }

                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                  Text(
                    text = "ADMIN CONTROL CENTER",
                    style = MaterialTheme.typography.titleSmall.copy(
                      fontWeight = FontWeight.ExtraBold,
                      letterSpacing = 0.85.sp,
                    ),
                    color = Color.White,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                  )
                  Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                  ) {
                    AdminBadgePill(
                      text = "COMMAND DECK",
                      accent = AdminTeal,
                    )
                    Text(
                      text = "${vipState.adminEmail.ifBlank { "Admin" }} · ${vipState.deviceShieldId.take(6).uppercase()}",
                      fontFamily = JetBrainsMonoFamily,
                      fontSize = 9.5.sp,
                      color = TextMuted,
                      maxLines = 1,
                      overflow = TextOverflow.Ellipsis,
                      modifier = Modifier.weight(1f, fill = false),
                    )
                  }
                }
              }

              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(2.dp),
              ) {
                if (totalAlertBadge > 0) {
                  Surface(
                    onClick = {
                      AppSoundEngine.playButtonClick(context)
                      selectedTab = 5
                    },
                    color = AdminRoseAlert.copy(alpha = 0.2f),
                    shape = RoundedCornerShape(999.dp),
                    border = BorderStroke(1.dp, AdminRoseAlert.copy(alpha = 0.72f)),
                  ) {
                    Row(
                      modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                      verticalAlignment = Alignment.CenterVertically,
                      horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                      Icon(
                        imageVector = AppIcons.GppBad,
                        contentDescription = "Locked or tamper intruder alert",
                        tint = AdminRoseAlert,
                        modifier = Modifier.size(13.dp),
                      )
                      Text(
                        text = "$totalAlertBadge",
                        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.ExtraBold),
                        color = AdminRoseAlert,
                      )
                    }
                  }
                }

                IconButton(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    onRefreshKeys()
                  },
                  enabled = !isAdminSyncing,
                  modifier = Modifier
                    .size(48.dp)
                    .testTag("admin_refresh_button"),
                ) {
                  if (isAdminSyncing) {
                    CircularProgressIndicator(
                      modifier = Modifier.size(18.dp),
                      strokeWidth = 2.dp,
                      color = AdminTeal,
                    )
                  } else {
                    Icon(
                      imageVector = Icons.Default.Refresh,
                      contentDescription = "Sync from Vercel",
                      tint = AdminTeal,
                      modifier = Modifier.size(20.dp),
                    )
                  }
                }

                IconButton(
                  onClick = {
                    AppSoundEngine.playButtonClick(context)
                    onSignOutAdmin()
                  },
                  modifier = Modifier
                    .size(48.dp)
                    .testTag("admin_top_signout_button"),
                ) {
                  Icon(
                    imageVector = AppIcons.Logout,
                    contentDescription = "Sign Out Admin",
                    tint = AdminRoseAlert,
                    modifier = Modifier.size(19.dp),
                  )
                }
              }
            }
          }

          Row(
            modifier = Modifier
              .fillMaxWidth()
              .horizontalScroll(rememberScrollState())
              .clip(RoundedCornerShape(16.dp))
              .background(AdminSurfaceCard.copy(alpha = 0.94f))
              .border(1.1.dp, AdminBorderSubtle, RoundedCornerShape(16.dp))
              .padding(5.dp),
            horizontalArrangement = Arrangement.spacedBy(5.dp),
          ) {
            tabs.forEachIndexed { idx, tab ->
              val selected = idx == selectedTab
              val selectedBg = tab.accent
              val selectedFg = if (tab.accent == AdminAmber) Color(0xFF1A1000) else Color(0xFF041418)
              Surface(
                onClick = {
                  AppSoundEngine.playButtonClick(context)
                  selectedTab = idx
                },
                shape = RoundedCornerShape(12.dp),
                color = if (selected) selectedBg else Color.Transparent,
                border = if (selected) BorderStroke(1.dp, Color.White.copy(alpha = 0.4f)) else null,
                modifier = Modifier
                  .height(40.dp)
                  .testTag("admin_tab_$idx"),
              ) {
                Row(
                  verticalAlignment = Alignment.CenterVertically,
                  horizontalArrangement = Arrangement.spacedBy(5.dp),
                  modifier = Modifier.padding(horizontal = 13.dp),
                ) {
                  Icon(
                    imageVector = tab.icon,
                    contentDescription = null,
                    tint = if (selected) selectedFg else tab.accent.copy(alpha = 0.85f),
                    modifier = Modifier.size(15.dp),
                  )
                  Text(
                    text = tab.title,
                    style = MaterialTheme.typography.labelSmall.copy(
                      fontSize = 11.sp,
                      fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.SemiBold,
                    ),
                    color = if (selected) selectedFg else TextMuted,
                    maxLines = 1,
                  )
                }
              }
            }
          }

          AnimatedVisibility(visible = !adminNotice.isNullOrBlank()) {
            Surface(
              onClick = onClearNotice,
              color = AdminEmeraldOk.copy(alpha = 0.14f),
              shape = RoundedCornerShape(12.dp),
              border = BorderStroke(1.dp, AdminEmeraldOk.copy(alpha = 0.55f)),
              modifier = Modifier.fillMaxWidth(),
            ) {
              Row(
                modifier = Modifier
                  .fillMaxWidth()
                  .padding(horizontal = 12.dp, vertical = 9.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically,
              ) {
                Text(
                  text = adminNotice.orEmpty(),
                  style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
                  color = AdminEmeraldOk,
                  modifier = Modifier.weight(1f),
                )
                Text(
                  text = "Dismiss",
                  style = MaterialTheme.typography.labelSmall.copy(
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                  ),
                  color = AdminTeal,
                  maxLines = 1,
                  softWrap = false,
                )
              }
            }
          }

          Box(
            modifier = Modifier
              .weight(1f)
              .fillMaxWidth(),
          ) {
            when (selectedTab) {
              0 -> AdminOverviewTab(
                adminKeys = adminKeys,
                usersCount = adminUsers.size,
                blockedCount = adminBlockedDevices.size,
                lockedCount = lockedCount,
                globalConfig = globalConfig,
                onUpdateGlobalConfig = onUpdateGlobalConfig,
              )
              1 -> AdminMessagingTab(
                globalConfig = globalConfig,
                onUpdateGlobalConfig = onUpdateGlobalConfig,
              )
              2 -> AdminCustomizationTab(
                globalConfig = globalConfig,
                onSaveConfig = onUpdateGlobalConfig,
                onResetDefaults = onResetGlobalConfig,
              )
              3 -> AdminKeysTab(
                adminKeys = adminKeys,
                onCreateKey = onCreateKey,
                onBulkCreateKeys = onBulkCreateKeys,
                onToggleKey = onToggleKey,
                onExtendKeyHours = onExtendKeyHours,
                onIncreaseKeySlots = onIncreaseKeySlots,
                onDeleteKey = onDeleteKey,
                onShowNotice = onShowNotice,
              )
              4 -> AdminFreePostTab(
                currentPost = vipFreePost,
                onPublishPost = onPublishVipFreePost,
              )
              5 -> AdminLiveDevicesTab(
                myDeviceId = vipState.deviceShieldId,
                adminUsers = adminUsers,
                usersLastSyncedMs = usersLastSyncedMs,
                adminKeys = adminKeys,
                blockedDevices = adminBlockedDevices,
                adminLockouts = adminLockouts,
                tamperAlerts = adminTamperAlerts,
                isSyncing = isAdminSyncing,
                onSyncAll = onRefreshKeys,
                onForceSyncUsers = onForceSyncUsers,
                onRevokeVipKey = onRevokeVipKey,
                onBlockDevice = onBlockDevice,
                onUnblockDevice = onUnblockDevice,
                onUnlockAdminLockout = onUnlockAdminLockout,
                onMarkTamperAlertRead = onMarkTamperAlertRead,
                onDeleteTamperAlert = onDeleteTamperAlert,
                onShowNotice = onShowNotice,
              )
              6 -> AdminFileLockTab(
                pyLockState = pyLockState,
                onPickFileUri = onPickPyLockUri,
                onLockSelectedFile = onEncryptPyLockScript,
                onUnlockSelectedFile = onUnlockLockedFile,
                onDirectDownload = onDirectDownloadPyLock,
                onClearTool = onClearPyLockTool,
                onClearMessages = onClearPyLockMessages,
                onShowNotice = onShowNotice,
              )
              7 -> AdminSecurityTab(
                vipState = vipState,
                globalConfig = globalConfig,
                totalKeysCount = adminKeys.size,
                openKeysCount = openKeysCount,
                blockedDevicesCount = adminBlockedDevices.size,
                lockedDevicesCount = lockedCount,
                isPasswordChanging = isPasswordChanging,
                passwordChangeError = passwordChangeError,
                passwordChangeSuccess = passwordChangeSuccess,
                vercelAdminSecrets = vercelAdminSecrets,
                vercelVerifyInProgress = vercelVerifyInProgress,
                vercelVerifyMessage = vercelVerifyMessage,
                vercelVerifyOk = vercelVerifyOk,
                currentSigningCertSha256 = currentSigningCertSha256,
                onClearPasswordMessages = onClearPasswordMessages,
                onChangeOnlinePassword = onChangeOnlinePassword,
                onVerifyVercelEndpoint = onVerifyVercelEndpoint,
                onSaveVercelDraft = onSaveVercelDraft,
                onResetVercelToBuiltinPassport = onResetVercelToBuiltinPassport,
                onClearVercelVerifyMessages = onClearVercelVerifyMessages,
                onPinCurrentApkSignature = onPinCurrentApkSignature,
                onClearPinnedSignatures = onClearPinnedSignatures,
                onOpenFileLockTab = { selectedTab = 6 },
                onShowNotice = onShowNotice,
                onSignOutAdmin = onSignOutAdmin,
              )
            }
          }

          Spacer(modifier = Modifier.height(2.dp))
        }
      }
    }
  }
}
