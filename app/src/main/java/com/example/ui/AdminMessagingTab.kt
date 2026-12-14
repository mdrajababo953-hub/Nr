package com.example.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.firebase.GlobalAppConfigRecord
import com.example.ui.theme.AdminAmber
import com.example.ui.theme.AdminBorderSubtle
import com.example.ui.theme.AdminCanvasDeep
import com.example.ui.theme.AdminCobalt
import com.example.ui.theme.AdminControlSwitchRow
import com.example.ui.theme.AdminEmeraldOk
import com.example.ui.theme.AdminIndigo
import com.example.ui.theme.AdminOnAmber
import com.example.ui.theme.AdminOnTeal
import com.example.ui.theme.AdminPresetChip
import com.example.ui.theme.AdminRoseAlert
import com.example.ui.theme.AdminSectionCard
import com.example.ui.theme.AdminTeal
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.NeonEmerald
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.SignalCrimson
import com.example.ui.theme.TextIce
import com.example.ui.theme.TextMuted

@Composable
internal fun AdminMessagingTab(
  globalConfig: GlobalAppConfigRecord,
  onUpdateGlobalConfig: (GlobalAppConfigRecord) -> Unit,
) {
  var announcement by remember(globalConfig.announcement) { mutableStateOf(globalConfig.announcement) }
  var bannerAccent by remember(globalConfig.bannerAccent) { mutableStateOf(globalConfig.bannerAccent.ifBlank { "GOLD" }) }
  var notifEnabled by remember(globalConfig.notifEnabled) { mutableStateOf(globalConfig.notifEnabled) }
  var notifTitle by remember(globalConfig.notifTitle) { mutableStateOf(globalConfig.notifTitle) }
  var notifMessage by remember(globalConfig.notifMessage) { mutableStateOf(globalConfig.notifMessage) }
  var notifAccent by remember(globalConfig.notifAccent) { mutableStateOf(globalConfig.notifAccent.ifBlank { "CYAN" }) }
  var groupJoinEnabled by remember(globalConfig.groupJoinEnabled) { mutableStateOf(globalConfig.groupJoinEnabled) }
  var groupJoinTitle by remember(globalConfig.groupJoinTitle) {
    mutableStateOf(globalConfig.groupJoinTitle.ifBlank { "Join Official Group" })
  }
  var groupJoinMessage by remember(globalConfig.groupJoinMessage) { mutableStateOf(globalConfig.groupJoinMessage) }
  var groupJoinUrl by remember(globalConfig.groupJoinUrl) { mutableStateOf(globalConfig.groupJoinUrl) }

  val saveMessagingConfig = {
    onUpdateGlobalConfig(
      globalConfig.copy(
        announcement = announcement.trim().take(300),
        bannerAccent = bannerAccent,
        notifEnabled = notifEnabled,
        notifTitle = notifTitle.trim().take(100),
        notifMessage = notifMessage.trim().take(400),
        notifAccent = notifAccent,
        groupJoinEnabled = groupJoinEnabled,
        groupJoinTitle = groupJoinTitle.trim().ifBlank { "Join Official Group" }.take(60),
        groupJoinMessage = groupJoinMessage.trim().take(240),
        groupJoinUrl = groupJoinUrl.trim().take(500),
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
      modifier = Modifier
        .fillMaxWidth()
        .horizontalScroll(rememberScrollState()),
      horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
      AdminPresetChip("Clear All Notices", AdminTeal) {
        announcement = ""
        notifEnabled = false
        notifTitle = ""
        notifMessage = ""
        onUpdateGlobalConfig(
          globalConfig.copy(announcement = "", notifEnabled = false, notifTitle = "", notifMessage = ""),
        )
      }
      AdminPresetChip("Disable Group Banner", AdminRoseAlert) {
        groupJoinEnabled = false
        onUpdateGlobalConfig(globalConfig.copy(groupJoinEnabled = false))
      }
    }

    AdminSectionCard(
      title = "Live Broadcasts & Pop-Up Alerts",
      subtitle = "Synced instantly to every user terminal via Vercel.",
      icon = AppIcons.Campaign,
      accent = AdminTeal,
      badgeText = "LIVE PUSH",
      modifier = Modifier.testTag("admin_broadcast_message_card"),
    ) {
      OutlinedTextField(
        value = announcement,
        onValueChange = { announcement = it.take(300) },
        singleLine = true,
        label = { Text("Top Banner Message (Always visible)", fontSize = 11.sp) },
        placeholder = { Text("e.g. Server updated — enjoy super fast runs!", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_announcement_input"),
      )

      AccentSelectorRow(
        label = "Banner Accent",
        selectedAccent = bannerAccent,
        onSelect = { bannerAccent = it },
      )

      if (announcement.isNotBlank()) {
        val previewColor = accentColorForName(bannerAccent)
        Surface(
          color = previewColor.copy(alpha = 0.12f),
          shape = RoundedCornerShape(10.dp),
          border = BorderStroke(0.9.dp, previewColor.copy(alpha = 0.55f)),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .padding(horizontal = 10.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Icon(AppIcons.Campaign, contentDescription = null, tint = previewColor, modifier = Modifier.size(14.dp))
            Text(
              text = announcement.trim(),
              style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.SemiBold),
              color = previewColor,
              maxLines = 2,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
      }

      AdminControlSwitchRow(
        title = "Pop-Up Alert Card",
        subtitle = "Highlight a dismissible notice card on every user's screen",
        checked = notifEnabled,
        onCheckedChange = { notifEnabled = it },
        activeTrack = AdminTeal,
        activeThumb = AdminOnTeal,
      )

      if (notifEnabled) {
        OutlinedTextField(
          value = notifTitle,
          onValueChange = { notifTitle = it.take(100) },
          singleLine = true,
          label = { Text("Alert Title", fontSize = 11.sp) },
          placeholder = { Text("e.g. Important Admin Notice", fontSize = 11.sp) },
          textStyle = TextStyle(fontSize = 12.sp),
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier
            .fillMaxWidth()
            .testTag("admin_notif_title_input"),
        )
        OutlinedTextField(
          value = notifMessage,
          onValueChange = { notifMessage = it.take(400) },
          minLines = 2,
          maxLines = 4,
          label = { Text("Alert Message Body", fontSize = 11.sp) },
          placeholder = { Text("Write your broadcast message for all users…", fontSize = 11.sp) },
          textStyle = TextStyle(fontSize = 12.sp),
          shape = RoundedCornerShape(12.dp),
          modifier = Modifier
            .fillMaxWidth()
            .testTag("admin_notif_message_input"),
        )
        AccentSelectorRow(
          label = "Alert Accent",
          selectedAccent = notifAccent,
          onSelect = { notifAccent = it },
        )
      }
    }

    AdminSectionCard(
      title = "Official Group Join Campaign",
      subtitle = "Promote your Telegram or WhatsApp channel in main screen & VIP portal.",
      icon = AppIcons.GroupAdd,
      accent = AdminCobalt,
      badgeText = if (groupJoinEnabled) "ACTIVE" else "HIDDEN",
      modifier = Modifier.testTag("admin_group_join_card"),
    ) {
      AdminControlSwitchRow(
        title = "Show Join Group Banner",
        subtitle = "Displays the clickable Join Group invite card to users",
        checked = groupJoinEnabled,
        onCheckedChange = { groupJoinEnabled = it },
        activeTrack = AdminIndigo,
        activeThumb = TextIce,
      )
      OutlinedTextField(
        value = groupJoinTitle,
        onValueChange = { groupJoinTitle = it.take(60) },
        singleLine = true,
        label = { Text("Group Button / Card Title", fontSize = 11.sp) },
        placeholder = { Text("Join Official Group", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_group_join_title_input"),
      )
      OutlinedTextField(
        value = groupJoinMessage,
        onValueChange = { groupJoinMessage = it.take(240) },
        singleLine = true,
        label = { Text("Invite Subtitle (Optional)", fontSize = 11.sp) },
        placeholder = { Text("Get daily scripts, VIP keys & live updates!", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_group_join_msg_input"),
      )
      OutlinedTextField(
        value = groupJoinUrl,
        onValueChange = { groupJoinUrl = it.take(500) },
        singleLine = true,
        label = { Text("Group Link (https://t.me/... or WhatsApp URL)", fontSize = 11.sp) },
        placeholder = { Text("https://t.me/your_group", fontSize = 11.sp) },
        textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.sp),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
          .fillMaxWidth()
          .testTag("admin_group_join_url_input"),
      )
    }

    Button(
      onClick = saveMessagingConfig,
      shape = RoundedCornerShape(999.dp),
      colors = ButtonDefaults.buttonColors(containerColor = AdminAmber, contentColor = AdminOnAmber),
      modifier = Modifier
        .fillMaxWidth()
        .height(48.dp)
        .testTag("admin_save_config_button"),
    ) {
      Icon(AppIcons.Campaign, contentDescription = null, modifier = Modifier.size(16.dp))
      Spacer(modifier = Modifier.width(6.dp))
      Text("Save & Push Messages to Users", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold))
    }

    Spacer(modifier = Modifier.height(12.dp))
  }
}

@Composable
private fun AccentSelectorRow(
  label: String,
  selectedAccent: String,
  onSelect: (String) -> Unit,
) {
  Row(
    modifier = Modifier
      .fillMaxWidth()
      .horizontalScroll(rememberScrollState()),
    horizontalArrangement = Arrangement.spacedBy(6.dp),
    verticalAlignment = Alignment.CenterVertically,
  ) {
    Text(
      text = "$label:",
      style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
      color = TextMuted,
    )
    listOf("GOLD", "CYAN", "EMERALD", "CRIMSON").forEach { accentName ->
      val selected = selectedAccent.equals(accentName, ignoreCase = true)
      val color = accentColorForName(accentName)
      Surface(
        onClick = { onSelect(accentName) },
        shape = RoundedCornerShape(999.dp),
        color = if (selected) color else AdminCanvasDeep,
        border = BorderStroke(1.dp, if (selected) color else AdminBorderSubtle),
        modifier = Modifier.height(34.dp),
      ) {
        Row(
          modifier = Modifier.padding(horizontal = 10.dp),
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = accentName,
            style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
            color = if (selected) Color(0xFF060910) else color,
          )
        }
      }
    }
  }
}

private fun accentColorForName(name: String): Color = when (name.uppercase()) {
  "CYAN" -> ElectricCyan
  "EMERALD" -> NeonEmerald
  "CRIMSON" -> SignalCrimson
  else -> RoyalGold
}
