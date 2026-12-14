package com.example.ui

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.ui.theme.AdminAmber
import com.example.ui.theme.AdminBadgePill
import com.example.ui.theme.AdminBorderSubtle
import com.example.ui.theme.AdminCanvasDeep
import com.example.ui.theme.AdminCobalt
import com.example.ui.theme.AdminEmeraldOk
import com.example.ui.theme.AdminIndigo
import com.example.ui.theme.AdminOnAmber
import com.example.ui.theme.AdminOnTeal
import com.example.ui.theme.AdminRoseAlert
import com.example.ui.theme.AdminSectionCard
import com.example.ui.theme.AdminSurfaceElevated
import com.example.ui.theme.AdminTeal
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.TextIce
import com.example.ui.theme.TextMuted

@Composable
internal fun AdminFileLockTab(
  pyLockState: PyLockToolState,
  onPickFileUri: (Uri) -> Unit,
  onLockSelectedFile: (mode: PyLockPasswordMode, customPassword: String, keepExactName: Boolean, validityDays: Int) -> Unit,
  onUnlockSelectedFile: (mode: PyLockPasswordMode, customPassword: String) -> Unit,
  onDirectDownload: ((fileName: String, mimeType: String) -> Unit) -> Unit,
  onClearTool: () -> Unit,
  onClearMessages: () -> Unit,
  onShowNotice: (String) -> Unit,
) {
  val context = LocalContext.current
  var selectedOption by remember { mutableStateOf(PyLockPasswordMode.STEALTH_PY_A9X) }
  var validityDaysInput by remember { mutableStateOf("30") }

  LaunchedEffect(pyLockState.sourceFileName, pyLockState.isPythonFile, pyLockState.isAlreadyLockedFile) {
    if (
      pyLockState.sourceFileName.isNotBlank() &&
      !pyLockState.isPythonFile &&
      !pyLockState.isAlreadyLockedFile &&
      selectedOption == PyLockPasswordMode.STEALTH_PY_A9X
    ) {
      selectedOption = PyLockPasswordMode.APP_EXCLUSIVE
    }
  }

  val rawParsedDays = validityDaysInput.trim().toIntOrNull()
  val parsedValidityDays = when {
    rawParsedDays == null -> 30
    rawParsedDays <= 0 -> 0
    else -> rawParsedDays.coerceIn(1, 3650)
  }
  val validityBadge = if (parsedValidityDays <= 0) "Lifetime" else "${parsedValidityDays}d"
  val effectiveMode = when {
    selectedOption == PyLockPasswordMode.APP_OPAQUE_A9XBD -> PyLockPasswordMode.APP_OPAQUE_A9XBD
    pyLockState.isPythonFile && selectedOption == PyLockPasswordMode.STEALTH_PY_A9X ->
      PyLockPasswordMode.STEALTH_PY_A9X
    else -> PyLockPasswordMode.APP_EXCLUSIVE
  }

  val filePickerLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.OpenDocument(),
  ) { uri ->
    if (uri != null) {
      onPickFileUri(uri)
    }
  }

  val fileExportLauncher = rememberLauncherForActivityResult(
    contract = ActivityResultContracts.CreateDocument("*/*"),
  ) { uri ->
    val bytes = if (pyLockState.outputBytes.isNotEmpty()) {
      pyLockState.outputBytes
    } else {
      pyLockState.encryptedCode.toByteArray(Charsets.UTF_8)
    }
    if (uri != null && bytes.isNotEmpty()) {
      try {
        context.contentResolver.openOutputStream(uri)?.use { out ->
          out.write(bytes)
          out.flush()
        }
        onShowNotice("Saved ${pyLockState.outputFileName.ifBlank { "locked_file" }} successfully!")
      } catch (t: Throwable) {
        onShowNotice("Failed to save file: ${t.localizedMessage ?: "Write error"}")
      }
    }
  }

  Column(
    modifier = Modifier
      .fillMaxSize()
      .verticalScroll(rememberScrollState()),
    verticalArrangement = Arrangement.spacedBy(12.dp),
  ) {
    AdminSectionCard(
      title = "A9X V12 File Protection",
      subtitle = "1. Upload file  •  2. Set validity days  •  3. Tap Protect (App-Only A9X V12).",
      icon = Icons.Default.Lock,
      accent = AdminAmber,
      badgeText = "A9X V12",
      modifier = Modifier.testTag("admin_file_lock_card"),
    ) {
      Surface(
        color = AdminEmeraldOk.copy(alpha = 0.11f),
        shape = RoundedCornerShape(12.dp),
        border = BorderStroke(1.dp, AdminEmeraldOk.copy(alpha = 0.5f)),
        modifier = Modifier.fillMaxWidth(),
      ) {
        Row(
          modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 11.dp, vertical = 9.dp),
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
          Icon(
            imageVector = AppIcons.VerifiedUser,
            contentDescription = null,
            tint = AdminEmeraldOk,
            modifier = Modifier.size(18.dp),
          )
          Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
              text = stringResource(R.string.admin_file_lock_badge),
              style = MaterialTheme.typography.labelSmall.copy(
                fontSize = 10.sp,
                fontWeight = FontWeight.ExtraBold,
              ),
              color = AdminEmeraldOk,
            )
            Text(
              text = "•••••••••••••••••••••••••••••• (Locked in Native Shield)",
              fontFamily = JetBrainsMonoFamily,
              fontSize = 10.sp,
              color = TextMuted,
              maxLines = 1,
              overflow = TextOverflow.Ellipsis,
            )
          }
        }
      }

      if (pyLockState.sourceFileName.isBlank()) {
        Surface(
          onClick = {
            onClearMessages()
            filePickerLauncher.launch(arrayOf("*/*"))
          },
          shape = RoundedCornerShape(14.dp),
          color = AdminTeal.copy(alpha = 0.09f),
          border = BorderStroke(1.2.dp, AdminTeal.copy(alpha = 0.68f)),
          modifier = Modifier
            .fillMaxWidth()
            .testTag("admin_file_lock_pick_btn"),
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .padding(horizontal = 14.dp, vertical = 16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
          ) {
            Icon(
              imageVector = AppIcons.OpenInNew,
              contentDescription = "Upload file",
              tint = AdminTeal,
              modifier = Modifier.size(24.dp),
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
              Text(
                text = "Upload File to Lock or Unlock",
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                color = AdminTeal,
              )
              Text(
                text = "Supports .py scripts, .A9X vaults, .a9xbd containers & binaries (max 10 MB)",
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                color = TextMuted,
              )
            }
          }
        }
      } else {
        Surface(
          color = AdminCanvasDeep.copy(alpha = 0.94f),
          shape = RoundedCornerShape(12.dp),
          border = BorderStroke(
            1.dp,
            (if (pyLockState.syntaxValid) AdminEmeraldOk else AdminAmber).copy(alpha = 0.6f),
          ),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Row(
            modifier = Modifier
              .fillMaxWidth()
              .padding(start = 11.dp, end = 4.dp, top = 8.dp, bottom = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
              Text(
                text = "${pyLockState.sourceFileName} (${pyLockState.sourceBytes} B)",
                fontFamily = JetBrainsMonoFamily,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Bold,
                color = AdminTeal,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
              if (pyLockState.detectedLockFormat.isNotBlank()) {
                Text(
                  text = pyLockState.detectedLockFormat,
                  fontFamily = JetBrainsMonoFamily,
                  fontSize = 9.5.sp,
                  color = AdminAmber,
                  maxLines = 1,
                  overflow = TextOverflow.Ellipsis,
                )
              }
              Text(
                text = pyLockState.syntaxMessage.ifBlank { "Uploaded" },
                fontFamily = JetBrainsMonoFamily,
                fontSize = 9.5.sp,
                color = if (pyLockState.syntaxValid) AdminEmeraldOk else AdminRoseAlert,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
              )
            }
            OutlinedButton(
              onClick = {
                onClearMessages()
                filePickerLauncher.launch(arrayOf("*/*"))
              },
              shape = RoundedCornerShape(999.dp),
              border = BorderStroke(1.dp, AdminTeal.copy(alpha = 0.65f)),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = AdminTeal),
              modifier = Modifier
                .height(48.dp)
                .testTag("admin_file_lock_pick_btn"),
            ) {
              Text("Replace", style = MaterialTheme.typography.labelSmall.copy(fontWeight = FontWeight.Bold))
            }
            IconButton(
              onClick = {
                onClearTool()
                onShowNotice("Cleared uploaded file from locker.")
              },
              modifier = Modifier
                .size(48.dp)
                .testTag("admin_file_lock_clear_btn"),
            ) {
              Icon(
                imageVector = AppIcons.DeleteOutline,
                contentDescription = "Remove uploaded file",
                tint = AdminRoseAlert,
                modifier = Modifier.size(19.dp),
              )
            }
          }
        }
      }

      if (!pyLockState.isAlreadyLockedFile) {
        val pyOptionEnabled = pyLockState.sourceFileName.isBlank() || pyLockState.isPythonFile
        if (effectiveMode != PyLockPasswordMode.APP_OPAQUE_A9XBD) {
          Surface(
            color = AdminSurfaceElevated.copy(alpha = 0.72f),
            shape = RoundedCornerShape(12.dp),
            border = BorderStroke(0.9.dp, AdminBorderSubtle),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Column(
              modifier = Modifier
                .fillMaxWidth()
                .padding(11.dp),
              verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
              Text(
                text = "Validity Duration ($validityBadge)",
                style = MaterialTheme.typography.labelSmall.copy(
                  fontSize = 10.5.sp,
                  fontWeight = FontWeight.Bold,
                ),
                color = AdminTeal,
              )
              Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
              ) {
                listOf(1 to "1d", 7 to "7d", 30 to "30d", 0 to "Lifetime").forEach { (days, label) ->
                  val active = parsedValidityDays == days
                  Surface(
                    onClick = {
                      validityDaysInput = days.toString()
                      onClearMessages()
                    },
                    shape = RoundedCornerShape(999.dp),
                    color = if (active) AdminTeal.copy(alpha = 0.24f) else AdminCanvasDeep,
                    border = BorderStroke(
                      1.dp,
                      if (active) AdminTeal else AdminBorderSubtle,
                    ),
                    modifier = Modifier
                      .weight(1f)
                      .height(40.dp)
                      .testTag("admin_a9x_days_chip_$days"),
                  ) {
                    Row(
                      verticalAlignment = Alignment.CenterVertically,
                      horizontalArrangement = Arrangement.Center,
                    ) {
                      Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall.copy(
                          fontSize = 10.5.sp,
                          fontWeight = if (active) FontWeight.ExtraBold else FontWeight.SemiBold,
                        ),
                        color = if (active) AdminTeal else TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                      )
                    }
                  }
                }
              }
              OutlinedTextField(
                value = validityDaysInput,
                onValueChange = { raw ->
                  validityDaysInput = raw.filter { it.isDigit() }.take(4)
                  onClearMessages()
                },
                singleLine = true,
                enabled = !pyLockState.isProcessing,
                label = { Text("Custom Validity Days (0 = Lifetime)", fontSize = 11.sp) },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number, imeAction = ImeAction.Done),
                textStyle = TextStyle(fontFamily = JetBrainsMonoFamily, fontSize = 12.5.sp),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier
                  .fillMaxWidth()
                  .testTag("admin_a9x_validity_days_input"),
              )
            }
          }
        } else {
          Surface(
            color = AdminIndigo.copy(alpha = 0.12f),
            shape = RoundedCornerShape(10.dp),
            border = BorderStroke(0.9.dp, AdminIndigo.copy(alpha = 0.45f)),
            modifier = Modifier.fillMaxWidth(),
          ) {
            Row(
              modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 11.dp, vertical = 9.dp),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(
                text = "Opaque headerless container · no readable metadata",
                style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.5.sp),
                color = TextIce,
                modifier = Modifier.weight(1f),
              )
              AdminBadgePill(text = "LIFETIME", accent = AdminCobalt)
            }
          }
        }

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Text(
            text = "A9X V12 Output Mode",
            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold),
            color = AdminCobalt,
          )

          LockTierOptionCard(
            title = stringResource(R.string.admin_file_lock_opt1_title),
            description = if (pyOptionEnabled) {
              stringResource(R.string.admin_file_lock_opt1_desc)
            } else {
              "Requires a .py Python source file. Use .A9X V12 Vault for non-Python binaries."
            },
            badge = "A9X V11 .PY",
            icon = AppIcons.Shield,
            accent = AdminTeal,
            selected = effectiveMode == PyLockPasswordMode.STEALTH_PY_A9X && pyOptionEnabled,
            enabled = pyOptionEnabled,
            tag = "admin_file_lock_opt_py",
            onClick = {
              selectedOption = PyLockPasswordMode.STEALTH_PY_A9X
              onClearMessages()
            },
          )

          LockTierOptionCard(
            title = stringResource(R.string.admin_file_lock_opt2_title),
            description = stringResource(R.string.admin_file_lock_opt2_desc),
            badge = "A9X V12 BIN",
            icon = Icons.Default.Lock,
            accent = AdminAmber,
            selected = effectiveMode == PyLockPasswordMode.APP_EXCLUSIVE,
            enabled = true,
            tag = "admin_file_lock_opt_a9x",
            onClick = {
              selectedOption = PyLockPasswordMode.APP_EXCLUSIVE
              onClearMessages()
            },
          )

          LockTierOptionCard(
            title = stringResource(R.string.admin_file_lock_opt3_title),
            description = stringResource(R.string.admin_file_lock_opt3_desc),
            badge = "ZERO-CLUE",
            icon = AppIcons.VerifiedUser,
            accent = AdminIndigo,
            selected = effectiveMode == PyLockPasswordMode.APP_OPAQUE_A9XBD,
            enabled = true,
            tag = "admin_file_lock_opt_a9xbd",
            onClick = {
              selectedOption = PyLockPasswordMode.APP_OPAQUE_A9XBD
              onClearMessages()
            },
          )
        }
      }

      AnimatedVisibility(visible = !pyLockState.error.isNullOrBlank()) {
        Surface(
          color = AdminRoseAlert.copy(alpha = 0.14f),
          shape = RoundedCornerShape(10.dp),
          border = BorderStroke(1.dp, AdminRoseAlert.copy(alpha = 0.55f)),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Icon(AppIcons.ErrorOutline, contentDescription = null, tint = AdminRoseAlert, modifier = Modifier.size(16.dp))
            Text(pyLockState.error.orEmpty(), style = MaterialTheme.typography.labelSmall, color = AdminRoseAlert)
          }
        }
      }

      AnimatedVisibility(visible = !pyLockState.success.isNullOrBlank()) {
        Surface(
          color = AdminEmeraldOk.copy(alpha = 0.14f),
          shape = RoundedCornerShape(10.dp),
          border = BorderStroke(1.dp, AdminEmeraldOk.copy(alpha = 0.55f)),
          modifier = Modifier.fillMaxWidth(),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
          ) {
            Icon(Icons.Default.CheckCircle, contentDescription = null, tint = AdminEmeraldOk, modifier = Modifier.size(16.dp))
            Text(pyLockState.success.orEmpty(), style = MaterialTheme.typography.labelSmall, color = AdminEmeraldOk)
          }
        }
      }

      if (pyLockState.isAlreadyLockedFile) {
        Button(
          onClick = { onUnlockSelectedFile(effectiveMode, "") },
          enabled = !pyLockState.isProcessing,
          shape = RoundedCornerShape(999.dp),
          colors = ButtonDefaults.buttonColors(containerColor = AdminTeal, contentColor = AdminOnTeal),
          modifier = Modifier
            .fillMaxWidth()
            .height(48.dp)
            .testTag("admin_file_unlock_btn"),
        ) {
          if (pyLockState.isProcessing) {
            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = AdminOnTeal)
            Spacer(modifier = Modifier.width(6.dp))
            Text("Decrypting & Verifying…", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold))
          } else {
            Icon(AppIcons.LockOpen, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("Unlock & Verify Locked File", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold))
          }
        }
      } else {
        val actionColor = when (effectiveMode) {
          PyLockPasswordMode.STEALTH_PY_A9X -> AdminTeal
          PyLockPasswordMode.APP_OPAQUE_A9XBD -> AdminCobalt
          else -> AdminAmber
        }
        val actionTextColor = when (effectiveMode) {
          PyLockPasswordMode.STEALTH_PY_A9X -> AdminOnTeal
          PyLockPasswordMode.APP_OPAQUE_A9XBD -> Color(0xFF06091A)
          else -> AdminOnAmber
        }
        val actionLabel = when (effectiveMode) {
          PyLockPasswordMode.STEALTH_PY_A9X -> "Protect A9X V11 (.py · $validityBadge)"
          PyLockPasswordMode.APP_OPAQUE_A9XBD -> "Protect Zero-Clue (.a9xbd)"
          else -> "Protect A9X V12 Vault (.A9X · $validityBadge)"
        }
        Button(
          onClick = { onLockSelectedFile(effectiveMode, "", false, parsedValidityDays) },
          enabled = !pyLockState.isProcessing &&
            (pyLockState.sourceRawBytes.isNotEmpty() || pyLockState.sourceContent.isNotBlank()) &&
            (!pyLockState.isPythonFile || pyLockState.syntaxValid),
          shape = RoundedCornerShape(999.dp),
          colors = ButtonDefaults.buttonColors(containerColor = actionColor, contentColor = actionTextColor),
          modifier = Modifier
            .fillMaxWidth()
            .height(48.dp)
            .testTag("admin_file_lock_encrypt_btn"),
        ) {
          if (pyLockState.isProcessing) {
            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp, color = actionTextColor)
            Spacer(modifier = Modifier.width(6.dp))
            Text("Encrypting & Locking…", style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold))
          } else {
            Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(16.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text(actionLabel, style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold))
          }
        }
      }

      AnimatedVisibility(visible = pyLockState.hasOutput) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Button(
              onClick = {
                onDirectDownload { fallbackName, _ ->
                  fileExportLauncher.launch(fallbackName)
                }
              },
              enabled = !pyLockState.isProcessing,
              shape = RoundedCornerShape(999.dp),
              colors = ButtonDefaults.buttonColors(containerColor = AdminEmeraldOk, contentColor = AdminOnTeal),
              modifier = Modifier
                .weight(1f)
                .height(48.dp)
                .testTag("admin_file_lock_download_btn"),
            ) {
              Icon(AppIcons.ArrowDownward, contentDescription = null, modifier = Modifier.size(16.dp))
              Spacer(modifier = Modifier.width(6.dp))
              Text(
                text = "Direct Download",
                style = MaterialTheme.typography.labelLarge.copy(fontWeight = FontWeight.Bold),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
              )
            }
            OutlinedButton(
              onClick = {
                fileExportLauncher.launch(pyLockState.outputFileName.ifBlank { "locked_file.A9X" })
              },
              shape = RoundedCornerShape(999.dp),
              border = BorderStroke(1.dp, AdminAmber),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = AdminAmber),
              modifier = Modifier
                .height(48.dp)
                .testTag("admin_file_lock_save_btn"),
            ) {
              Text("Save As…", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold))
            }
          }

          Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            if (pyLockState.encryptedCode.isNotEmpty()) {
              OutlinedButton(
                onClick = {
                  copyAdminText(context, pyLockState.outputFileName.ifBlank { "Locked Script" }, pyLockState.encryptedCode)
                  onShowNotice("Copied ${pyLockState.outputFileName} (${pyLockState.encryptedCode.length} chars).")
                },
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, AdminTeal),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = AdminTeal),
                modifier = Modifier
                  .weight(1f)
                  .height(48.dp)
                  .testTag("admin_file_lock_copy_btn"),
              ) {
                Icon(AppIcons.ContentCopy, contentDescription = null, modifier = Modifier.size(15.dp))
                Spacer(modifier = Modifier.width(5.dp))
                Text("Copy Text", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold))
              }
            }
            OutlinedButton(
              onClick = {
                onClearTool()
                onShowNotice("Cleared output from File Lock workspace.")
              },
              shape = RoundedCornerShape(999.dp),
              border = BorderStroke(1.dp, AdminRoseAlert),
              colors = ButtonDefaults.outlinedButtonColors(contentColor = AdminRoseAlert),
              modifier = Modifier
                .weight(1f)
                .height(48.dp)
                .testTag("admin_file_lock_delete_btn"),
            ) {
              Icon(AppIcons.DeleteOutline, contentDescription = null, modifier = Modifier.size(15.dp))
              Spacer(modifier = Modifier.width(4.dp))
              Text("Clear", style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Bold))
            }
          }
        }
      }
    }

    Spacer(modifier = Modifier.height(12.dp))
  }
}

@Composable
private fun LockTierOptionCard(
  title: String,
  description: String,
  badge: String,
  icon: ImageVector,
  accent: Color,
  selected: Boolean,
  enabled: Boolean,
  tag: String,
  onClick: () -> Unit,
) {
  val borderColor = when {
    !enabled -> AdminBorderSubtle.copy(alpha = 0.4f)
    selected -> accent
    else -> AdminBorderSubtle
  }
  val containerColor = when {
    !enabled -> AdminCanvasDeep.copy(alpha = 0.5f)
    selected -> accent.copy(alpha = 0.14f)
    else -> AdminSurfaceElevated.copy(alpha = 0.72f)
  }
  Surface(
    onClick = onClick,
    enabled = enabled,
    shape = RoundedCornerShape(14.dp),
    color = containerColor,
    border = BorderStroke(if (selected) 1.4.dp else 0.9.dp, borderColor),
    modifier = Modifier
      .fillMaxWidth()
      .testTag(tag),
  ) {
    Row(
      modifier = Modifier
        .fillMaxWidth()
        .padding(horizontal = 12.dp, vertical = 10.dp),
      verticalAlignment = Alignment.CenterVertically,
      horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
      Icon(
        imageVector = icon,
        contentDescription = null,
        tint = if (enabled) accent else TextMuted.copy(alpha = 0.45f),
        modifier = Modifier.size(20.dp),
      )
      Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(
          modifier = Modifier.fillMaxWidth(),
          horizontalArrangement = Arrangement.SpaceBetween,
          verticalAlignment = Alignment.CenterVertically,
        ) {
          Text(
            text = title,
            style = MaterialTheme.typography.labelMedium.copy(
              fontWeight = if (selected) FontWeight.ExtraBold else FontWeight.Bold,
            ),
            color = if (enabled) (if (selected) accent else TextIce) else TextMuted.copy(alpha = 0.55f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
          )
          Spacer(modifier = Modifier.width(6.dp))
          AdminBadgePill(
            text = badge,
            accent = if (enabled) accent else TextMuted,
          )
        }
        Text(
          text = description,
          style = MaterialTheme.typography.labelSmall.copy(fontSize = 10.sp, lineHeight = 13.5.sp),
          color = if (enabled) TextMuted else TextMuted.copy(alpha = 0.45f),
        )
      }
    }
  }
}
