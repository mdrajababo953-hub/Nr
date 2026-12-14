package com.example.ui

import android.view.HapticFeedbackConstants
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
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
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import com.example.R
import com.example.ui.theme.ChampagneGold
import com.example.ui.theme.CyberViolet
import com.example.ui.theme.ElectricCyan
import com.example.ui.theme.ImperialGoldBright
import com.example.ui.theme.JetBrainsMonoFamily
import com.example.ui.theme.NeonEmerald
import com.example.ui.theme.NeonMagenta
import com.example.ui.theme.ObsidianFrost
import com.example.ui.theme.OrbitronFamily
import com.example.ui.theme.RoyalGold
import com.example.ui.theme.TextIce
import com.example.ui.theme.TextMuted
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlinx.coroutines.launch

private data class IntroEmberSpec(
  val xFrac: Float,
  val speed: Float,
  val phase: Float,
  val radiusDp: Float,
  val isGold: Boolean,
)

private val IntroEmbers = listOf(
  IntroEmberSpec(0.11f, 1.0f, 0.05f, 2.2f, false),
  IntroEmberSpec(0.22f, 1.25f, 0.34f, 1.7f, true),
  IntroEmberSpec(0.31f, 0.90f, 0.68f, 2.5f, false),
  IntroEmberSpec(0.42f, 1.15f, 0.18f, 1.9f, true),
  IntroEmberSpec(0.56f, 1.05f, 0.52f, 2.3f, true),
  IntroEmberSpec(0.67f, 1.30f, 0.81f, 1.6f, false),
  IntroEmberSpec(0.79f, 0.95f, 0.27f, 2.4f, false),
  IntroEmberSpec(0.89f, 1.20f, 0.62f, 2.0f, true),
  IntroEmberSpec(0.16f, 1.10f, 0.89f, 1.8f, true),
  IntroEmberSpec(0.84f, 1.00f, 0.12f, 2.1f, false),
)

@Composable
internal fun GamingIntroOverlay(
  visible: Boolean,
  rgbSweepBrush: Brush,
  rgbAngle: Float,
  onEnterSystem: () -> Unit,
) {
  AnimatedVisibility(
    visible = visible,
    enter = fadeIn(tween(240)),
    exit = fadeOut(tween(340)),
    modifier = Modifier
      .fillMaxSize()
      .zIndex(80f),
  ) {
    val view = LocalView.current
    val scope = rememberCoroutineScope()
    var exiting by remember { mutableStateOf(false) }

    val portalReveal = remember { Animatable(0f) }
    val titleReveal = remember { Animatable(0f) }
    val bootGauge = remember { Animatable(0f) }
    val launchShockwave = remember { Animatable(0f) }
    val exitZoom = remember { Animatable(1f) }
    val exitAlpha = remember { Animatable(1f) }
    val exitWarp = remember { Animatable(0f) }

    val triggerEnter: () -> Unit = {
      if (!exiting) {
        exiting = true
        runCatching { view.performHapticFeedback(HapticFeedbackConstants.CONFIRM) }
        AppSoundEngine.playButtonClick(view.context)
        scope.launch {
          launch {
            exitWarp.animateTo(1f, tween(durationMillis = 360, easing = FastOutSlowInEasing))
          }
          launch {
            exitZoom.animateTo(1.16f, tween(durationMillis = 360, easing = FastOutSlowInEasing))
          }
          exitAlpha.animateTo(0f, tween(durationMillis = 340, easing = FastOutSlowInEasing))
          onEnterSystem()
        }
      }
    }

    BackHandler(enabled = visible) {
      triggerEnter()
    }

    LaunchedEffect(Unit) {
      launch {
        portalReveal.animateTo(1f, tween(durationMillis = 820, easing = FastOutSlowInEasing))
      }
      launch {
        launchShockwave.animateTo(1f, tween(durationMillis = 1350, easing = FastOutSlowInEasing))
      }
      launch {
        titleReveal.animateTo(1f, tween(durationMillis = 960, easing = FastOutSlowInEasing))
      }
      bootGauge.animateTo(1f, tween(durationMillis = 1280, easing = FastOutSlowInEasing))
    }

    val infinite = rememberInfiniteTransition(label = "ariyanBotV9Intro")
    val gridScroll by infinite.animateFloat(
      initialValue = 0f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 1900, easing = LinearEasing),
        repeatMode = RepeatMode.Restart,
      ),
      label = "gridScroll",
    )
    val emberPhase by infinite.animateFloat(
      initialValue = 0f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 5200, easing = LinearEasing),
        repeatMode = RepeatMode.Restart,
      ),
      label = "emberPhase",
    )
    val wingFlap by infinite.animateFloat(
      initialValue = -1f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 1450, easing = FastOutSlowInEasing),
        repeatMode = RepeatMode.Reverse,
      ),
      label = "introWingFlap",
    )
    val wingGlowPulse by infinite.animateFloat(
      initialValue = 0.58f,
      targetValue = 1f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 1200, easing = FastOutSlowInEasing),
        repeatMode = RepeatMode.Reverse,
      ),
      label = "introWingGlow",
    )
    val hudCounterSpin by infinite.animateFloat(
      initialValue = 360f,
      targetValue = 0f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 7400, easing = LinearEasing),
        repeatMode = RepeatMode.Restart,
      ),
      label = "hudCounterSpin",
    )
    val shimmerTravel by infinite.animateFloat(
      initialValue = 0f,
      targetValue = 1400f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 2500, easing = LinearEasing),
        repeatMode = RepeatMode.Restart,
      ),
      label = "titleShimmer",
    )
    val pulseGlow by infinite.animateFloat(
      initialValue = 0.72f,
      targetValue = 1.0f,
      animationSpec = infiniteRepeatable(
        animation = tween(durationMillis = 1150, easing = FastOutSlowInEasing),
        repeatMode = RepeatMode.Reverse,
      ),
      label = "ctaPulse",
    )

    val titleShimmerBrush = Brush.linearGradient(
      colors = listOf(
        ImperialGoldBright,
        ChampagneGold,
        Color.White,
        ElectricCyan,
        RoyalGold,
        ImperialGoldBright,
      ),
      start = Offset(shimmerTravel - 420f, 0f),
      end = Offset(shimmerTravel + 240f, 220f),
    )

    // Stationary horizontal traveling light gradient for VERSION 9 (never rotates!)
    val versionGlowBrush = Brush.linearGradient(
      colors = listOf(
        ElectricCyan,
        ImperialGoldBright,
        NeonMagenta,
        NeonEmerald,
        ElectricCyan,
      ),
      start = Offset(shimmerTravel * 0.65f - 280f, 0f),
      end = Offset(shimmerTravel * 0.65f + 220f, 0f),
    )

    BoxWithConstraints(
      modifier = Modifier
        .fillMaxSize()
        .alpha(exitAlpha.value)
        .scale(exitZoom.value)
        .background(
          Brush.radialGradient(
            colors = listOf(
              Color(0xFF0B142C),
              Color(0xFF050814),
              Color(0xFF020409),
            ),
          ),
        )
        .onPreviewKeyEvent { keyEvent ->
          if (
            keyEvent.type == KeyEventType.KeyUp &&
            (keyEvent.key == Key.Enter || keyEvent.key == Key.NumPadEnter)
          ) {
            triggerEnter()
            true
          } else {
            false
          }
        }
        .testTag("gaming_intro_overlay"),
    ) {
      val isCompactWidth = maxWidth < 360.dp

      Image(
        painter = painterResource(R.drawable.img_vip_sovereign_backdrop_1796487892392),
        contentDescription = null,
        contentScale = ContentScale.Crop,
        modifier = Modifier
          .fillMaxSize()
          .alpha(0.36f * portalReveal.value),
      )

      Canvas(modifier = Modifier.fillMaxSize()) {
        val w = size.width
        val h = size.height
        val cx = w / 2f
        val emblemCy = h * 0.34f
        val openV = portalReveal.value

        // Horizon 3D cyber perspective grid across lower viewport
        val horizonY = h * 0.63f
        val bottomY = h
        val rayCount = 12
        for (i in -rayCount..rayCount) {
          val frac = i.toFloat() / rayCount.toFloat()
          val endX = cx + frac * w * 1.45f
          drawLine(
            brush = Brush.verticalGradient(
              colors = listOf(
                Color.Transparent,
                ElectricCyan.copy(alpha = 0.22f * openV),
                CyberViolet.copy(alpha = 0.16f * openV),
              ),
              startY = horizonY,
              endY = bottomY,
            ),
            start = Offset(cx + frac * w * 0.08f, horizonY),
            end = Offset(endX, bottomY),
            strokeWidth = 1.dp.toPx(),
          )
        }
        val rows = 9
        for (r in 0 until rows) {
          val raw = ((r.toFloat() / rows) + gridScroll / rows) % 1f
          val depth = raw * raw
          val y = horizonY + (bottomY - horizonY) * depth
          drawLine(
            color = ElectricCyan.copy(alpha = (0.06f + 0.24f * depth) * openV),
            start = Offset(0f, y),
            end = Offset(w, y),
            strokeWidth = (0.7f + depth * 1.2f).dp.toPx(),
          )
        }

        drawLine(
          brush = Brush.horizontalGradient(
            listOf(
              Color.Transparent,
              ElectricCyan.copy(alpha = 0.55f * openV),
              RoyalGold.copy(alpha = 0.65f * openV),
              ElectricCyan.copy(alpha = 0.55f * openV),
              Color.Transparent,
            ),
          ),
          start = Offset(0f, horizonY),
          end = Offset(w, horizonY),
          strokeWidth = 1.6.dp.toPx(),
        )

        // Concentric Cyber-Portal HUD Rings behind winged crest
        val auraR = 175.dp.toPx() * openV
        if (auraR > 4f) {
          drawCircle(
            brush = Brush.radialGradient(
              colors = listOf(
                ImperialGoldBright.copy(alpha = 0.28f * openV),
                ElectricCyan.copy(alpha = 0.22f * openV),
                CyberViolet.copy(alpha = 0.12f * openV),
                Color.Transparent,
              ),
              center = Offset(cx, emblemCy),
              radius = auraR,
            ),
            radius = auraR,
            center = Offset(cx, emblemCy),
          )
        }

        val outerHudR = 114.dp.toPx() * openV
        if (outerHudR > 8f) {
          rotate(degrees = hudCounterSpin, pivot = Offset(cx, emblemCy)) {
            for (seg in 0 until 24) {
              val angRad = Math.toRadians((seg * 15).toDouble())
              val inner = outerHudR - if (seg % 3 == 0) 8.dp.toPx() else 4.dp.toPx()
              drawLine(
                color = (if (seg % 2 == 0) ElectricCyan else ImperialGoldBright)
                  .copy(alpha = 0.55f * openV),
                start = Offset(
                  cx + inner * cos(angRad).toFloat(),
                  emblemCy + inner * sin(angRad).toFloat(),
                ),
                end = Offset(
                  cx + outerHudR * cos(angRad).toFloat(),
                  emblemCy + outerHudR * sin(angRad).toFloat(),
                ),
                strokeWidth = (if (seg % 3 == 0) 2.2f else 1.2f).dp.toPx(),
                cap = StrokeCap.Round,
              )
            }
          }
        }

        val launchSw = launchShockwave.value
        if (launchSw in 0.01f..0.99f) {
          val r = (w.coerceAtLeast(h) * 0.58f) * launchSw
          drawCircle(
            color = ElectricCyan.copy(alpha = ((1f - launchSw) * 0.45f).coerceIn(0f, 1f)),
            radius = r,
            center = Offset(cx, emblemCy),
            style = Stroke(width = (3.4f * (1f - launchSw)).dp.toPx().coerceAtLeast(0.5f)),
          )
        }
        val warpV = exitWarp.value
        if (warpV > 0.01f) {
          val wr = (w.coerceAtLeast(h) * 0.85f) * warpV
          drawCircle(
            color = ImperialGoldBright.copy(alpha = ((1f - warpV) * 0.65f).coerceIn(0f, 1f)),
            radius = wr,
            center = Offset(cx, h * 0.5f),
            style = Stroke(width = 6.dp.toPx()),
          )
        }

        IntroEmbers.forEach { sp ->
          val prog = (emberPhase * sp.speed + sp.phase) % 1f
          val sway = sin((prog * 2f * PI).toDouble()).toFloat() * 12.dp.toPx()
          val px = w * sp.xFrac + sway
          val py = h * (1.02f - prog * 1.04f)
          val sparkAlpha = when {
            prog < 0.15f -> prog / 0.15f
            prog > 0.80f -> (1f - prog) / 0.20f
            else -> 1f
          }.coerceIn(0f, 1f) * 0.72f * openV
          val c = if (sp.isGold) ImperialGoldBright else ElectricCyan
          drawCircle(color = c.copy(alpha = sparkAlpha * 0.35f), radius = (sp.radiusDp * 2.1f).dp.toPx(), center = Offset(px, py))
          drawCircle(color = c.copy(alpha = sparkAlpha), radius = sp.radiusDp.dp.toPx(), center = Offset(px, py))
        }
      }

      Column(
        modifier = Modifier
          .fillMaxSize()
          .windowInsetsPadding(WindowInsets.safeDrawing)
          .widthIn(max = 540.dp)
          .align(Alignment.Center)
          .padding(horizontal = 20.dp, vertical = 18.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.SpaceBetween,
      ) {
        // Top HUD Status Strip
        Surface(
          shape = RoundedCornerShape(999.dp),
          color = ObsidianFrost,
          border = BorderStroke(1.dp, versionGlowBrush),
          modifier = Modifier
            .padding(top = 6.dp)
            .alpha(titleReveal.value),
        ) {
          Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
          ) {
            Box(
              modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(NeonEmerald.copy(alpha = pulseGlow)),
            )
            Text(
              text = stringResource(R.string.intro_hud_badge),
              fontFamily = JetBrainsMonoFamily,
              fontWeight = FontWeight.Bold,
              fontSize = 10.5.sp,
              letterSpacing = 1.6.sp,
              color = ChampagneGold,
            )
          }
        }

        // Centerpiece: Large Animated Luminous Wings on BOTH sides of User Logo + ARIYAN BOT + Static Glowing VERSION 9
        Column(
          horizontalAlignment = Alignment.CenterHorizontally,
          modifier = Modifier
            .fillMaxWidth()
            .graphicsLayer {
              val s = 0.86f + 0.14f * portalReveal.value
              scaleX = s
              scaleY = s
              alpha = titleReveal.value.coerceIn(0f, 1f)
            },
        ) {
          Box(
            modifier = Modifier
              .fillMaxWidth()
              .height(176.dp)
              .testTag("gaming_intro_winged_emblem"),
            contentAlignment = Alignment.Center,
          ) {
            // Dual huge animated, flapping, glowing wings behind & flanking the logo
            Canvas(modifier = Modifier.fillMaxSize()) {
              val cx = size.width / 2f
              val cy = size.height * 0.56f
              val maxReach = (size.width * 0.46f).coerceAtLeast(112.dp.toPx())

              drawCircle(
                brush = Brush.radialGradient(
                  colors = listOf(
                    ImperialGoldBright.copy(alpha = 0.34f * wingGlowPulse),
                    ElectricCyan.copy(alpha = 0.24f * wingGlowPulse),
                    Color.Transparent,
                  ),
                  center = Offset(cx, cy),
                  radius = 86.dp.toPx(),
                ),
                radius = 86.dp.toPx(),
                center = Offset(cx, cy),
              )

              drawIntroGrandWingHalf(
                isRight = false,
                cx = cx,
                cy = cy,
                maxReach = maxReach,
                flapWave = wingFlap,
                glowPulse = wingGlowPulse,
              )
              drawIntroGrandWingHalf(
                isRight = true,
                cx = cx,
                cy = cy,
                maxReach = maxReach,
                flapWave = wingFlap,
                glowPulse = wingGlowPulse,
              )

              // Luminous feather-tip energy sparkles
              val sparkOffset = 58.dp.toPx() + wingFlap * 6.dp.toPx()
              drawIntroStarSparkle(
                center = Offset(cx - maxReach * 0.88f, cy - sparkOffset * 0.55f),
                radius = 5.5.dp.toPx(),
                color = ImperialGoldBright,
                alpha = wingGlowPulse,
              )
              drawIntroStarSparkle(
                center = Offset(cx + maxReach * 0.88f, cy - sparkOffset * 0.55f),
                radius = 5.5.dp.toPx(),
                color = ElectricCyan,
                alpha = wingGlowPulse,
              )
            }

            // Central User Logo Crest with luminous ring
            Box(
              modifier = Modifier
                .size(104.dp)
                .drawBehind {
                  rotate(degrees = rgbAngle) {
                    drawCircle(
                      brush = rgbSweepBrush,
                      radius = size.minDimension / 2f,
                      style = Stroke(width = 4.2.dp.toPx()),
                    )
                  }
                }
                .padding(5.dp)
                .clip(CircleShape)
                .background(Color(0xFF070C1A))
                .border(1.5.dp, ImperialGoldBright.copy(alpha = 0.85f), CircleShape),
              contentAlignment = Alignment.Center,
            ) {
              Image(
                painter = painterResource(R.drawable.app_icon_fg_1795872182028),
                contentDescription = stringResource(R.string.cd_intro_emblem),
                contentScale = ContentScale.Crop,
                modifier = Modifier
                  .fillMaxSize()
                  .clip(CircleShape),
              )
            }
          }

          Spacer(modifier = Modifier.height(10.dp))

          // Hero Title: ARIYAN BOT
          Text(
            text = stringResource(R.string.intro_brand_title),
            textAlign = TextAlign.Center,
            maxLines = 1,
            style = TextStyle(
              fontFamily = OrbitronFamily,
              fontWeight = FontWeight.Black,
              fontSize = if (isCompactWidth) 28.sp else 35.sp,
              letterSpacing = if (isCompactWidth) 2.2.sp else 3.4.sp,
              brush = titleShimmerBrush,
              shadow = Shadow(
                color = ElectricCyan.copy(alpha = 0.65f),
                offset = Offset(0f, 0f),
                blurRadius = 22f,
              ),
            ),
            modifier = Modifier
              .fillMaxWidth()
              .testTag("gaming_intro_title"),
          )

          Spacer(modifier = Modifier.height(14.dp))

          // VERSION 9 — Stationary (NO rotation!) with animated neon lighting border & aura
          Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.fillMaxWidth(),
          ) {
            Box(
              modifier = Modifier
                .weight(1f)
                .height(1.8.dp)
                .background(
                  Brush.horizontalGradient(
                    listOf(Color.Transparent, ElectricCyan.copy(alpha = 0.90f * pulseGlow)),
                  ),
                ),
            )
            Spacer(modifier = Modifier.width(12.dp))
            Box(
              modifier = Modifier
                .drawBehind {
                  drawRoundRect(
                    brush = versionGlowBrush,
                    cornerRadius = CornerRadius(14.dp.toPx()),
                    style = Stroke(width = 4.2.dp.toPx()),
                    alpha = 0.45f * pulseGlow,
                  )
                }
                .clip(RoundedCornerShape(14.dp))
                .background(
                  Brush.horizontalGradient(
                    listOf(Color(0xFF0A1630), Color(0xFF1A1205), Color(0xFF0A1630)),
                  ),
                )
                .border(
                  width = 1.6.dp,
                  brush = versionGlowBrush,
                  shape = RoundedCornerShape(14.dp),
                )
                .padding(horizontal = 24.dp, vertical = 10.dp),
            ) {
              Text(
                text = stringResource(R.string.intro_version_badge),
                style = TextStyle(
                  fontFamily = OrbitronFamily,
                  fontWeight = FontWeight.ExtraBold,
                  fontSize = if (isCompactWidth) 16.sp else 19.sp,
                  letterSpacing = 3.8.sp,
                  brush = versionGlowBrush,
                  shadow = Shadow(
                    color = ImperialGoldBright.copy(alpha = 0.72f * pulseGlow),
                    offset = Offset(0f, 0f),
                    blurRadius = 16f,
                  ),
                ),
                modifier = Modifier.testTag("gaming_intro_version"),
              )
            }
            Spacer(modifier = Modifier.width(12.dp))
            Box(
              modifier = Modifier
                .weight(1f)
                .height(1.8.dp)
                .background(
                  Brush.horizontalGradient(
                    listOf(ImperialGoldBright.copy(alpha = 0.90f * pulseGlow), Color.Transparent),
                  ),
                ),
            )
          }

          Spacer(modifier = Modifier.height(20.dp))

          // Power-up Boot Telemetry Bar
          Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier
              .fillMaxWidth()
              .padding(horizontal = 18.dp),
          ) {
            Row(
              modifier = Modifier.fillMaxWidth(),
              horizontalArrangement = Arrangement.SpaceBetween,
              verticalAlignment = Alignment.CenterVertically,
            ) {
              Text(
                text = stringResource(R.string.intro_telemetry_label),
                fontFamily = JetBrainsMonoFamily,
                fontSize = 10.sp,
                letterSpacing = 1.1.sp,
                color = TextMuted,
              )
              Text(
                text = "${(bootGauge.value * 100f).toInt()}%",
                fontFamily = OrbitronFamily,
                fontWeight = FontWeight.Bold,
                fontSize = 11.sp,
                color = if (bootGauge.value >= 0.99f) NeonEmerald else ElectricCyan,
              )
            }
            Spacer(modifier = Modifier.height(7.dp))
            Box(
              modifier = Modifier
                .fillMaxWidth()
                .height(6.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(Color(0xFF0E172D))
                .border(0.7.dp, ElectricCyan.copy(alpha = 0.35f), RoundedCornerShape(999.dp)),
            ) {
              Box(
                modifier = Modifier
                  .fillMaxWidth(bootGauge.value.coerceIn(0.03f, 1f))
                  .height(6.dp)
                  .clip(RoundedCornerShape(999.dp))
                  .background(
                    Brush.horizontalGradient(
                      listOf(ElectricCyan, NeonEmerald, ImperialGoldBright),
                    ),
                  ),
              )
            }
          }
        }

        // Bottom Primary Gaming CTA Button: START
        Column(
          horizontalAlignment = Alignment.CenterHorizontally,
          modifier = Modifier
            .fillMaxWidth()
            .padding(bottom = 12.dp)
            .alpha(titleReveal.value),
        ) {
          Box(
            modifier = Modifier
              .fillMaxWidth()
              .height(58.dp)
              .minimumInteractiveComponentSize()
              .drawBehind {
                drawRoundRect(
                  brush = Brush.horizontalGradient(
                    listOf(
                      ElectricCyan.copy(alpha = 0.45f * pulseGlow),
                      ImperialGoldBright.copy(alpha = 0.52f * pulseGlow),
                      NeonMagenta.copy(alpha = 0.38f * pulseGlow),
                    ),
                  ),
                  cornerRadius = CornerRadius(18.dp.toPx()),
                  style = Stroke(width = 4.2.dp.toPx()),
                )
              }
              .clip(RoundedCornerShape(16.dp))
              .border(
                width = 1.6.dp,
                brush = Brush.horizontalGradient(
                  listOf(ElectricCyan, ImperialGoldBright, CyberViolet, ElectricCyan),
                ),
                shape = RoundedCornerShape(16.dp),
              ),
          ) {
            Button(
              onClick = triggerEnter,
              shape = RoundedCornerShape(16.dp),
              colors = ButtonDefaults.buttonColors(
                containerColor = Color(0xFF0A1428),
                contentColor = TextIce,
              ),
              modifier = Modifier
                .fillMaxSize()
                .testTag("gaming_intro_enter_button"),
            ) {
              Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.Center,
              ) {
                Icon(
                  imageVector = Icons.Filled.PlayArrow,
                  contentDescription = null,
                  tint = ImperialGoldBright,
                  modifier = Modifier.size(22.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                  text = stringResource(R.string.intro_enter_button),
                  fontFamily = OrbitronFamily,
                  fontWeight = FontWeight.ExtraBold,
                  fontSize = 17.sp,
                  letterSpacing = 3.6.sp,
                  color = ChampagneGold,
                )
              }
            }
          }
        }
      }
    }
  }
}

private fun DrawScope.drawIntroGrandWingHalf(
  isRight: Boolean,
  cx: Float,
  cy: Float,
  maxReach: Float,
  flapWave: Float,
  glowPulse: Float,
) {
  val side = if (isRight) 1f else -1f
  val anchorOffset = 36.dp.toPx()
  val featherReach = floatArrayOf(1.00f, 0.90f, 0.78f, 0.64f, 0.50f)
  val startOffsetsY = floatArrayOf(-24f, -12f, 2f, 16f, 28f)
  val tipOffsetsY = floatArrayOf(-76f, -50f, -22f, 8f, 34f)
  val bladeHeights = floatArrayOf(24f, 21f, 18f, 15f, 12f)

  for (i in featherReach.indices) {
    val reach = (maxReach - anchorOffset * 0.45f) * featherReach[i]
    val baseX = cx + side * (anchorOffset - i * 2.2.dp.toPx())
    val endX = baseX + side * reach
    val startY = cy + startOffsetsY[i].dp.toPx()
    val dynamicLift = flapWave * (13f - i * 1.9f).dp.toPx()
    val endY = cy + tipOffsetsY[i].dp.toPx() - dynamicLift
    val bladeThick = bladeHeights[i].dp.toPx()

    val featherPath = Path().apply {
      moveTo(baseX, startY - bladeThick * 0.35f)
      cubicTo(
        baseX + side * reach * 0.34f,
        startY - bladeThick * 0.95f - dynamicLift * 0.45f,
        baseX + side * reach * 0.74f,
        endY - bladeThick * 0.52f,
        endX,
        endY,
      )
      cubicTo(
        baseX + side * reach * 0.68f,
        endY + bladeThick * 0.62f,
        baseX + side * reach * 0.28f,
        startY + bladeThick * 0.52f,
        baseX,
        startY + bladeThick * 0.38f,
      )
      close()
    }

    val primaryColor = if (i % 2 == 0) ImperialGoldBright else ElectricCyan
    val secondaryColor = if (i % 2 == 0) ElectricCyan else RoyalGold

    drawPath(
      path = featherPath,
      brush = Brush.linearGradient(
        colors = listOf(
          primaryColor.copy(alpha = (0.38f - i * 0.04f) * glowPulse),
          secondaryColor.copy(alpha = (0.30f - i * 0.03f) * glowPulse),
          CyberViolet.copy(alpha = 0.28f * glowPulse),
        ),
        start = Offset(baseX, startY),
        end = Offset(endX, endY),
      ),
    )

    drawPath(
      path = featherPath,
      brush = Brush.linearGradient(
        colors = listOf(
          primaryColor.copy(alpha = 0.94f * glowPulse),
          secondaryColor.copy(alpha = 0.85f * glowPulse),
        ),
        start = Offset(baseX, startY),
        end = Offset(endX, endY),
      ),
      style = Stroke(
        width = (2.1f - i * 0.18f).dp.toPx(),
        cap = StrokeCap.Round,
        join = StrokeJoin.Round,
      ),
    )

    drawLine(
      color = Color.White.copy(alpha = (0.62f - i * 0.08f) * glowPulse),
      start = Offset(baseX + side * 5.dp.toPx(), startY),
      end = Offset(endX - side * 8.dp.toPx(), endY),
      strokeWidth = 1.0.dp.toPx(),
      cap = StrokeCap.Round,
    )
  }
}

private fun DrawScope.drawIntroStarSparkle(
  center: Offset,
  radius: Float,
  color: Color,
  alpha: Float,
) {
  val path = Path().apply {
    moveTo(center.x, center.y - radius)
    lineTo(center.x + radius * 0.28f, center.y - radius * 0.28f)
    lineTo(center.x + radius, center.y)
    lineTo(center.x + radius * 0.28f, center.y + radius * 0.28f)
    lineTo(center.x, center.y + radius)
    lineTo(center.x - radius * 0.28f, center.y + radius * 0.28f)
    lineTo(center.x - radius, center.y)
    lineTo(center.x - radius * 0.28f, center.y - radius * 0.28f)
    close()
  }
  drawPath(path = path, color = color.copy(alpha = alpha.coerceIn(0f, 1f)))
}
