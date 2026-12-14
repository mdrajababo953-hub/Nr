package com.example.ui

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
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.firebase.GlobalAppConfigRecord
import com.example.ui.theme.AdminAmber
import com.example.ui.theme.AdminBorderSubtle
import com.example.ui.theme.AdminCanvasDeep
import com.example.ui.theme.AdminCobalt
import com.example.ui.theme.AdminOnAmber
import com.example.ui.theme.AdminSurfaceCard
import com.example.ui.theme.AdminTeal
import com.example.ui.theme.CyberViolet
import com.example.ui.theme.DeepGoldSurface
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.ImperialGoldBright
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.NeonEmerald
import com.example.ui.theme.OnRoyalGold
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.SignalAmber
import com.example.ui.theme.SignalCrimson

@Composable
internal fun AdminCustomizationTab(
  globalConfig: GlobalAppConfigRecord,
  onSaveConfig: (GlobalAppConfigRecord) -> Unit,
  onResetDefaults: () -> Unit,
) {
  var appTitleOverride by remember(globalConfig.appTitleOverride) { mutableStateOf(globalConfig.appTitleOverride) }
  var appSubtitleOverride by remember(globalConfig.appSubtitleOverride) { mutableStateOf(globalConfig.appSubtitleOverride) }
  var terminalFontSizeSp by remember(globalConfig.terminalFontSizeSp) { mutableIntStateOf(globalConfig.terminalFontSizeSp.coerceIn(8, 16)) }
  var lightingMode by remember(globalConfig.lightingMode) { mutableStateOf(globalConfig.lightingMode.ifBlank { "STANDARD" }) }
  var vipWingsEnabled by remember(globalConfig.vipWingsEnabled) { mutableStateOf(globalConfig.vipWingsEnabled) }
  var vipWelcomeNote by remember(globalConfig.vipWelcomeNote) { mutableStateOf(globalConfig.vipWelcomeNote) }
  var allowFloatingWindow by remember(globalConfig.allowFloatingWindow) { mutableStateOf(globalConfig.allowFloatingWindow) }

  Column(
    modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    StudioSectionCard("App Branding & Header", AppIcons.Palette, RoyalGold) {
      OutlinedTextField(
        value = appTitleOverride,
        onValueChange = { appTitleOverride = it.take(40) },
        singleLine = true,
        label = { Text("Custom App Header Title", fontSize = 11.sp) },
        placeholder = { Text("ARIYAN GLORY PRO", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().testTag("studio_title_input"),
      )
      OutlinedTextField(
        value = appSubtitleOverride,
        onValueChange = { appSubtitleOverride = it.take(60) },
        singleLine = true,
        label = { Text("Custom Header Subtitle (Optional)", fontSize = 11.sp) },
        placeholder = { Text("Optional tagline under title…", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth().testTag("studio_subtitle_input"),
      )

      Surface(
        color = DeepGoldSurface.copy(alpha = 0.65f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, RoyalGold.copy(alpha = 0.55f)),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Row(
          modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.SpaceBetween,
        ) {
          Column(modifier = Modifier.weight(1f)) {
            Text(appTitleOverride.trim().ifBlank { "ARIYAN GLORY PRO" }, style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.ExtraBold), color = ImperialGoldBright, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (appSubtitleOverride.isNotBlank()) {
              Text(appSubtitleOverride.trim(), style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp), color = ElectricCyan, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
          }
          Surface(color = NeonEmerald.copy(alpha = 0.16f), shape = RoundedCornerShape(999.dp), border = BorderStroke(0.8.dp, NeonEmerald.copy(alpha = 0.55f))) {
            Text("V5 ENGINE", style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.sp, fontWeight = FontWeight.Bold), color = NeonEmerald, modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp))
          }
        }
      }
    }

    StudioSectionCard("Console Display & Effects", AppIcons.Tune, ElectricCyan) {
      Text("Console Font Size (${terminalFontSizeSp}sp)", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold), color = ElectricCyan)
      Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        listOf(8, 9, 10, 11, 12, 14, 16).forEach { spVal ->
          ChipSelector("${spVal}sp", terminalFontSizeSp == spVal, ElectricCyan, Color(0xFF041418)) { terminalFontSizeSp = spVal }
        }
      }

      Text("RGB Glow Mode ($lightingMode)", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold), color = CyberViolet)
      Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        listOf("OFF", "SUBTLE", "STANDARD", "TURBO").forEach { mode ->
          val accent = when (mode) { "TURBO" -> NeonEmerald; "STANDARD" -> RoyalGold; "SUBTLE" -> ElectricCyan; else -> SignalAmber }
          ChipSelector(mode, lightingMode.equals(mode, true), accent, Color(0xFF050912)) { lightingMode = mode }
        }
      }

      StudioSwitchRow("Animated VIP Wings", "Show animated gold wings in VIP dialog", vipWingsEnabled, { vipWingsEnabled = it }, RoyalGold, OnRoyalGold)
      OutlinedTextField(
        value = vipWelcomeNote,
        onValueChange = { vipWelcomeNote = it.take(160) },
        singleLine = true,
        label = { Text("VIP Welcome Note (Optional)", fontSize = 11.sp) },
        placeholder = { Text("Welcome to Royal VIP Lounge!", fontSize = 11.sp) },
        textStyle = TextStyle(fontSize = 12.sp),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier.fillMaxWidth(),
      )
      StudioSwitchRow("Allow Floating Window", "Allow user to open floating PiP terminal", allowFloatingWindow, { allowFloatingWindow = it }, NeonEmerald, Color(0xFF041410))
    }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
      Button(
        onClick = {
          onSaveConfig(
            globalConfig.copy(
              appTitleOverride = appTitleOverride.trim().take(40),
              appSubtitleOverride = appSubtitleOverride.trim().take(60),
              terminalFontSizeSp = terminalFontSizeSp.coerceIn(8, 16),
              lightingMode = lightingMode,
              vipWingsEnabled = vipWingsEnabled,
              vipWelcomeNote = vipWelcomeNote.trim().take(160),
              allowFloatingWindow = allowFloatingWindow,
            ),
          )
        },
        shape = RoundedCornerShape(999.dp),
        colors = ButtonDefaults.buttonColors(containerColor = AdminAmber, contentColor = AdminOnAmber),
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp),
        modifier = Modifier.weight(1.3f).height(48.dp).testTag("studio_apply_button"),
      ) {
        Icon(AppIcons.VerifiedUser, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(modifier = Modifier.width(6.dp))
        Text("Apply Studio Settings", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold), maxLines = 1)
      }
      OutlinedButton(
        onClick = onResetDefaults,
        shape = RoundedCornerShape(999.dp),
        border = BorderStroke(1.dp, SignalAmber),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = SignalAmber),
        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 12.dp),
        modifier = Modifier.weight(0.9f).height(48.dp).testTag("studio_reset_button"),
      ) {
        Icon(AppIcons.RestartAlt, contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(modifier = Modifier.width(4.dp))
        Text("Reset", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold), maxLines = 1)
      }
    }
    Spacer(modifier = Modifier.height(16.dp))
  }
}

@Composable
private fun StudioSectionCard(title: String, icon: androidx.compose.ui.graphics.vector.ImageVector, accent: Color, content: @Composable () -> Unit) {
  Surface(color = AdminSurfaceCard.copy(alpha = 0.94f), shape = RoundedCornerShape(18.dp), border = BorderStroke(1.1.dp, accent.copy(alpha = 0.45f)), modifier = Modifier.fillMaxWidth()) {
    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
      Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
        Icon(icon, contentDescription = null, tint = accent, modifier = Modifier.size(17.dp))
        Text(title, style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold), color = accent)
      }
      content()
    }
  }
}

@Composable
private fun StudioSwitchRow(title: String, subtitle: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit, activeTrack: Color, activeThumb: Color) {
  Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
      Text(title, style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold), color = MaterialTheme.colorScheme.onSurface)
      Text(subtitle, style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    Switch(checked = checked, onCheckedChange = onCheckedChange, colors = SwitchDefaults.colors(checkedThumbColor = activeThumb, checkedTrackColor = activeTrack, uncheckedTrackColor = AdminCanvasDeep, uncheckedBorderColor = AdminBorderSubtle))
  }
}

@Composable
private fun ChipSelector(label: String, selected: Boolean, accent: Color, selectedText: Color, onClick: () -> Unit) {
  Surface(
    onClick = onClick,
    shape = RoundedCornerShape(999.dp),
    color = if (selected) accent else AdminCanvasDeep,
    border = BorderStroke(1.dp, if (selected) accent else AdminBorderSubtle),
    modifier = Modifier.height(34.dp),
  ) {
    Row(modifier = Modifier.padding(horizontal = 12.dp), verticalAlignment = Alignment.CenterVertically) {
      Text(label, style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold), color = if (selected) selectedText else accent)
    }
  }
}
