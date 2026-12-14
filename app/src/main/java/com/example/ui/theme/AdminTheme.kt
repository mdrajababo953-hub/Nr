package com.example.ui.theme

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Distinct Sovereign Command Deck palette for the Admin Panel.
 * Uses Cobalt-Obsidian surfaces with Indigo, Electric Teal, and Warm Amber accents
 * to clearly separate Admin controls from user Cyan and VIP Gold modals.
 */
val AdminCanvasDeep = Color(0xFF060913)
val AdminCanvasMid = Color(0xFF0B1124)
val AdminSurfaceCard = Color(0xFF0D1528)
val AdminSurfaceElevated = Color(0xFF131E36)
val AdminHeaderSurface = Color(0xFF0A1123)
val AdminIndigo = Color(0xFF6366F1)
val AdminCobalt = Color(0xFF818CF8)
val AdminTeal = Color(0xFF2DD4BF)
val AdminOnTeal = Color(0xFF031E1B)
val AdminAmber = Color(0xFFF59E0B)
val AdminOnAmber = Color(0xFF1C1000)
val AdminEmeraldOk = Color(0xFF34D399)
val AdminRoseAlert = Color(0xFFFB7185)
val AdminBorderSubtle = Color(0xFF233252)

@Composable
internal fun AdminBadgePill(
  text: String,
  accent: Color,
  modifier: Modifier = Modifier,
) {
  Surface(
    color = accent.copy(alpha = 0.15f),
    shape = RoundedCornerShape(999.dp),
    border = BorderStroke(0.9.dp, accent.copy(alpha = 0.6f)),
    modifier = modifier,
  ) {
    Text(
      text = text,
      style = MaterialTheme.typography.labelSmall.copy(
        fontSize = 8.5.sp,
        fontWeight = FontWeight.ExtraBold,
        letterSpacing = 0.45.sp,
      ),
      color = accent,
      maxLines = 1,
      overflow = TextOverflow.Ellipsis,
      modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.5.dp),
    )
  }
}

@Composable
internal fun AdminSectionCard(
  title: String,
  subtitle: String? = null,
  icon: ImageVector,
  accent: Color,
  badgeText: String? = null,
  modifier: Modifier = Modifier,
  content: @Composable ColumnScope.() -> Unit,
) {
  Surface(
    color = AdminSurfaceCard.copy(alpha = 0.94f),
    shape = RoundedCornerShape(18.dp),
    border = BorderStroke(1.1.dp, accent.copy(alpha = 0.48f)),
    modifier = modifier.fillMaxWidth(),
  ) {
    Column(
      modifier = Modifier.padding(14.dp),
      verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
      ) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
          modifier = Modifier.weight(1f),
        ) {
          Surface(
            color = accent.copy(alpha = 0.14f),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(0.9.dp, accent.copy(alpha = 0.5f)),
            modifier = Modifier.size(30.dp),
          ) {
            Box(contentAlignment = Alignment.Center) {
              Icon(
                imageVector = icon,
                contentDescription = null,
                tint = accent,
                modifier = Modifier.size(16.dp),
              )
            }
          }
          Column(verticalArrangement = Arrangement.spacedBy(1.dp)) {
            Text(
              text = title,
              style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.ExtraBold),
              color = accent,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
            if (!subtitle.isNullOrBlank()) {
              Text(
                text = subtitle,
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
                color = TextMuted,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
              )
            }
          }
        }
        if (!badgeText.isNullOrBlank()) {
          AdminBadgePill(text = badgeText, accent = accent)
        }
      }
      content()
    }
  }
}

@Composable
internal fun AdminMetricTile(
  title: String,
  value: String,
  accent: Color,
  modifier: Modifier = Modifier,
) {
  Surface(
    color = AdminSurfaceElevated.copy(alpha = 0.92f),
    shape = RoundedCornerShape(14.dp),
    border = BorderStroke(1.dp, accent.copy(alpha = 0.45f)),
    modifier = modifier,
  ) {
    Column(
      modifier = Modifier.padding(vertical = 10.dp, horizontal = 6.dp),
      horizontalAlignment = Alignment.CenterHorizontally,
      verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
      Text(
        text = value,
        fontFamily = JetBrainsMonoFamily,
        fontWeight = FontWeight.ExtraBold,
        fontSize = 17.sp,
        color = accent,
        maxLines = 1,
      )
      Text(
        text = title,
        style = MaterialTheme.typography.labelSmall.copy(fontSize = 9.5.sp),
        color = TextMuted,
        maxLines = 1,
        overflow = TextOverflow.Ellipsis,
      )
    }
  }
}

@Composable
internal fun AdminControlSwitchRow(
  title: String,
  subtitle: String,
  checked: Boolean,
  onCheckedChange: (Boolean) -> Unit,
  activeTrack: Color,
  activeThumb: Color,
) {
  Surface(
    color = AdminSurfaceElevated.copy(alpha = 0.68f),
    shape = RoundedCornerShape(12.dp),
    border = BorderStroke(0.8.dp, if (checked) activeTrack.copy(alpha = 0.45f) else AdminBorderSubtle),
    modifier = Modifier.fillMaxWidth(),
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 12.dp, vertical = 8.dp),
      horizontalArrangement = Arrangement.SpaceBetween,
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Column(
        modifier = Modifier
          .weight(1f)
          .padding(end = 10.dp),
      ) {
        Text(
          text = title,
          style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
          color = TextIce,
        )
        Text(
          text = subtitle,
          style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp),
          color = TextMuted,
        )
      }
      Switch(
        checked = checked,
        onCheckedChange = onCheckedChange,
        colors = SwitchDefaults.colors(
          checkedThumbColor = activeThumb,
          checkedTrackColor = activeTrack,
          uncheckedTrackColor = AdminCanvasDeep,
          uncheckedBorderColor = AdminBorderSubtle,
        ),
      )
    }
  }
}

@Composable
internal fun AdminPresetChip(
  label: String,
  accent: Color,
  onClick: () -> Unit,
) {
  Surface(
    onClick = onClick,
    shape = RoundedCornerShape(999.dp),
    color = accent.copy(alpha = 0.14f),
    border = BorderStroke(1.dp, accent.copy(alpha = 0.58f)),
    modifier = Modifier.heightIn(min = 38.dp),
  ) {
    Row(
      modifier = Modifier.padding(horizontal = 13.dp, vertical = 8.dp),
      verticalAlignment = Alignment.CenterVertically,
    ) {
      Text(
        text = label,
        style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold),
        color = accent,
        maxLines = 1,
      )
    }
  }
}
