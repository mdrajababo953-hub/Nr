package com.example.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.VipAndPresenceRepository
import com.example.firebase.VipFreePostRecord
import com.example.firebase.VipKeyRecord
import com.example.ui.theme.AdminAmber
import com.example.ui.theme.AdminBorderSubtle
import com.example.ui.theme.AdminCanvasDeep
import com.example.ui.theme.AdminCobalt
import com.example.ui.theme.AdminControlSwitchRow
import com.example.ui.theme.AdminEmeraldOk
import com.example.ui.theme.AdminMetricTile
import com.example.ui.theme.AdminOnAmber
import com.example.ui.theme.AdminOnTeal
import com.example.ui.theme.AdminPresetChip
import com.example.ui.theme.AdminRoseAlert
import com.example.ui.theme.AdminSectionCard
import com.example.ui.theme.AdminTeal
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.TextIce

internal fun copyAdminText(context: Context, label: String, text: String) {
  val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
  cm?.setPrimaryClip(ClipData.newPlainText(label, text))
}

@Composable
internal fun AdminOverviewTab(
  adminKeys: List<VipKeyRecord>,
  usersCount: Int,
  blockedCount: Int,
  lockedCount: Int,
  globalConfig: GlobalAppConfigRecord,
  onUpdateGlobalConfig: (GlobalAppConfigRecord) -> Unit,
) {
  val totalRedemptions = adminKeys.sumOf { it.effectiveUsedCount }

  var maintenance by remember(globalConfig.maintenanceMode) { mutableStateOf(globalConfig.maintenanceMode) }
  var maintenanceMsg by remember(globalConfig.maintenanceMessage) { mutableStateOf(globalConfig.maintenanceMessage) }
  var vipOnly by remember(globalConfig.vipOnlyLaunch) { mutableStateOf(globalConfig.vipOnlyLaunch) }
  var inputLocked by remember(globalConfig.terminalInputLocked) { mutableStateOf(globalConfig.terminalInputLocked) }
  var allowDismissUpdate by remember(globalConfig.allowDismissUpdate) { mutableStateOf(globalConfig.allowDismissUpdate) }
  var forceUpdateUrl by remember(globalConfig.forceUpdateUrl) { mutableStateOf(globalConfig.forceUpdateUrl) }
  var supportUrl by remember(globalConfig.supportUrl) { mutableStateOf(globalConfig.supportUrl) }

  val saveRuntimeGates = {
    onUpdateGlobalConfig(
      globalConfig.copy(
        maintenanceMode = maintenance,
        maintenanceMessage = maintenanceMsg.trim().take(200),
        vipOnlyLaunch = vipOnly,
        terminalInputLocked = inputLocked,
        allowDismissUpdate = allowDismissUpdate,
        forceUpdateUrl = forceUpdateUrl.trim().take(500),
        supportUrl = supportUrl.trim().take(500),
      ),
    )
  }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState()),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    Row(
      modifier = Modifier.fillMaxWidth(),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      AdminMetricTile("Keys", adminKeys.size.toString(), AdminEmeraldOk, Modifier.weight(1f))
      AdminMetricTile("All Users", usersCount.toString(), AdminTeal, Modifier.weight(1f))
      AdminMetricTile("Uses", totalRedemptions.toString(), AdminAmber, Modifier.weight(1f))
      AdminMetricTile("Blocked", (blockedCount + lockedCount).toString(), AdminRoseAlert, Modifier.weight(1f))
    }

    AdminSectionCard(
      title = "Instant Runtime Presets",
      subtitle = "One-tap state switching for public mode, VIP gating, or emergency freeze.",
      icon = AppIcons.Bolt,
      accent = AdminCobalt,
      badgeText = "QUICK",
    ) {
      Row(
        modifier = Modifier
          .fillMaxWidth()
          .horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
      ) {
        AdminPresetChip("Public Open", AdminEmeraldOk) {
          maintenance = false; vipOnly = false; inputLocked = false
          onUpdateGlobalConfig(
            globalConfig.copy(
              maintenanceMode = false,
              vipOnlyLaunch = false,
              terminalInputLocked = false,
              blockNewRedemptions = false,
            ),
          )
        }
        AdminPresetChip("VIP Only", AdminAmber) {
          maintenance = false; vipOnly = true
          onUpdateGlobalConfig(globalConfig.copy(maintenanceMode = false, vipOnlyLaunch = true))
        }
        AdminPresetChip("Emergency Lock", AdminRoseAlert) {
          maintenance = true; inputLocked = true
          onUpdateGlobalConfig(
            globalConfig.copy(maintenanceMode = true, terminalInputLocked = true, blockNewRedemptions = true),
          )
        }
      }
    }

    AdminSectionCard(
      title = "Access Gates & Update Links",
      subtitle = "Control execution locks, VIP launch gate, forced APK updates, and support.",
      icon = AppIcons.RocketLaunch,
      accent = AdminAmber,
      badgeText = if (maintenance) "LOCKED" else "ONLINE",
    ) {
      AdminControlSwitchRow(
        title = "Maintenance Mode",
        subtitle = "Pause script launches for non-admin users",
        checked = maintenance,
        onCheckedChange = { maintenance = it },
        activeTrack = AdminRoseAlert,
        activeThumb = Color.White,
      )
      if (maintenance) {
        OutlinedTextField(
          value = maintenanceMsg,
          onValueChange = { maintenanceMsg = it.take(200) },
          singleLine = true,
          label = { Text("Maintenance Message", fontSize = 11.sp) },
          placeholder = { Text("Server upgrade in progress. Please check back soon…", fontSize = 11.sp) },
          textStyle = TextStyle(fontSize = 12.sp),
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier.fillMaxWidth(),
        )
      }

      AdminControlSwitchRow(
        title = "VIP-Only Gate",
        subtitle = "Require active VIP key to run scripts",
        checked = vipOnly,
        onCheckedChange = { vipOnly = it },
        activeTrack = AdminAmber,
        activeThumb = AdminOnAmber,
      )

      AdminControlSwitchRow(
        title = "Terminal Input Lock",
        subtitle = "Disable interactive stdin input for standard users",
        checked = inputLocked,
        onCheckedChange = { inputLocked = it },
        activeTrack = AdminCobalt,
        activeThumb = TextIce,
      )

      OutlinedTextField(
        value = forceUpdateUrl,
        onValueChange = { forceUpdateUrl = it.take(500) },
        singleLine = true,
        label = { Text("App Update Link (Optional)", fontSize = 11.sp) },
        placeholder = { Text("https://t.me/...", fontSize = 11.sp) },
        textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.sp),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_force_update_input"),
      )
      if (forceUpdateUrl.isNotBlank()) {
        AdminControlSwitchRow(
          title = "Allow Dismissing Update",
          subtitle = "Turn OFF to enforce a mandatory APK upgrade",
          checked = allowDismissUpdate,
          onCheckedChange = { allowDismissUpdate = it },
          activeTrack = AdminEmeraldOk,
          activeThumb = AdminOnTeal,
        )
      }
      OutlinedTextField(
        value = supportUrl,
        onValueChange = { supportUrl = it.take(500) },
        singleLine = true,
        label = { Text("Admin Support Link (Optional)", fontSize = 11.sp) },
        placeholder = { Text("https://t.me/admin_support", fontSize = 11.sp) },
        textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.sp),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_support_url_input"),
      )

      Button(
        onClick = saveRuntimeGates,
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = AdminAmber, contentColor = AdminOnAmber),
        modifier = Modifier
          .fillMaxWidth()
          .height(48.dp)
          .testTag("admin_save_config_button"),
      ) {
        Text("Save & Push Command Deck", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold))
      }
    }

    Spacer(modifier = Modifier.height(12.dp))
  }
}

@Composable
internal fun AdminFreePostTab(
  currentPost: VipFreePostRecord,
  onPublishPost: (enabled: Boolean, title: String, content: String, linkUrl: String) -> Unit,
) {
  val context = LocalContext.current
  var enabled by remember(currentPost.enabled) { mutableStateOf(currentPost.enabled) }
  var title by remember(currentPost.title) { mutableStateOf(currentPost.title.ifBlank { "vip key free" }) }
  var content by remember(currentPost.content) { mutableStateOf(currentPost.content) }
  var linkUrl by remember(currentPost.linkUrl) { mutableStateOf(currentPost.linkUrl) }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState()),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .horizontalScroll(rememberScrollState()),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      AdminPresetChip("Free Trial Drop", AdminEmeraldOk) {
        title = "vip key free"
        content = "Free 2H Trial Key: TRIAL-FREE-2026\nTap 'goo' below for more daily keys!"
      }
      AdminPresetChip("Channel Notice", AdminTeal) {
        title = "vip key free"
        content = "Daily fresh VIP keys posted inside our Official Telegram Channel!"
      }
      if (VipAndPresenceRepository.sanitizeHttpUrl(linkUrl).isNotEmpty()) {
        AdminPresetChip("Test Link", AdminAmber) {
          val safe = VipAndPresenceRepository.sanitizeHttpUrl(linkUrl)
          if (safe.isNotEmpty()) {
            try {
              context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(safe)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            } catch (_: Exception) {}
          }
        }
      }
    }

    AdminSectionCard(
      title = "VIP Sheet Free Key Post",
      subtitle = "Publish free trial drops or sponsor links visible inside the VIP dialog.",
      icon = AppIcons.Star,
      accent = AdminEmeraldOk,
      badgeText = if (enabled) "VISIBLE" else "HIDDEN",
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Text(
          text = "Show 'vip key free' Banner",
          style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
          color = AdminEmeraldOk,
          modifier = Modifier.weight(1f),
        )
        Switch(
          checked = enabled,
          onCheckedChange = { enabled = it },
          colors = SwitchDefaults.colors(
            checkedThumbColor = AdminOnTeal,
            checkedTrackColor = AdminEmeraldOk,
            uncheckedTrackColor = AdminCanvasDeep,
            uncheckedBorderColor = AdminBorderSubtle,
          ),
        )
      }

      OutlinedTextField(
        value = title,
        onValueChange = { title = it.take(100) },
        singleLine = true,
        label = { Text("Post Headline", fontSize = 11.5.sp) },
        textStyle = TextStyle(fontSize = 12.5.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_post_title_input"),
      )
      OutlinedTextField(
        value = content,
        onValueChange = { content = it.take(1000) },
        minLines = 2,
        maxLines = 4,
        label = { Text("Free Key / Announcement Text", fontSize = 11.5.sp) },
        placeholder = { Text("Enter free VIP key or announcement visible to everyone inside VIP modal…", fontSize = 11.sp) },
        leadingIcon = { Icon(AppIcons.Key, contentDescription = null, tint = RoyalGold, modifier = Modifier.size(18.dp)) },
        textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_post_content_input"),
      )
      OutlinedTextField(
        value = linkUrl,
        onValueChange = { linkUrl = it.take(500) },
        singleLine = true,
        label = { Text("External Link URL (Optional · shows 'goo' button)", fontSize = 11.5.sp) },
        placeholder = { Text("https://...", fontSize = 11.5.sp) },
        leadingIcon = { Icon(AppIcons.Link, contentDescription = null, tint = AdminTeal, modifier = Modifier.size(18.dp)) },
        textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.sp),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_post_link_input"),
      )

      Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(
          onClick = { onPublishPost(true, title.trim().ifBlank { "vip key free" }, content.trim(), linkUrl.trim()) },
          shape = RoundedCornerShape(999.dp),
          colors = ButtonDefaults.buttonColors(containerColor = AdminEmeraldOk, contentColor = AdminOnTeal),
          modifier = Modifier
            .weight(1.2f)
            .height(48.dp)
            .testTag("admin_post_publish_button"),
        ) {
          Text("Publish Free Post", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.ExtraBold))
        }
        OutlinedButton(
          onClick = { enabled = false; onPublishPost(false, title.trim(), content.trim(), linkUrl.trim()) },
          shape = RoundedCornerShape(999.dp),
          border = BorderStroke(1.dp, AdminRoseAlert),
          colors = ButtonDefaults.outlinedButtonColors(contentColor = AdminRoseAlert),
          contentPadding = PaddingValues(horizontal = 8.dp),
          modifier = Modifier
            .weight(0.9f)
            .height(48.dp)
            .testTag("admin_post_hide_button"),
        ) {
          Icon(AppIcons.VisibilityOff, contentDescription = null, modifier = Modifier.size(15.dp))
          Spacer(modifier = Modifier.width(4.dp))
          Text("Hide Post", style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold), maxLines = 1)
        }
      }
    }

    val previewPost = VipFreePostRecord(
      enabled = enabled && (content.isNotBlank() || linkUrl.isNotBlank()),
      title = title.ifBlank { "vip key free" },
      content = content,
      linkUrl = linkUrl,
    )
    if (previewPost.hasVisiblePost) {
      VipFreePostBannerCard(post = previewPost, copied = false, onCopyContent = {}, onGooClick = {})
    }
    Spacer(modifier = Modifier.height(12.dp))
  }
}
