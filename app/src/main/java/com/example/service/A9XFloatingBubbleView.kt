package com.example.service

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.SweepGradient
import android.graphics.Typeface
import android.view.View
import android.view.animation.LinearInterpolator
import androidx.core.content.res.ResourcesCompat
import com.example.R
import com.example.python.RunnerStatus
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.cos
import kotlin.math.sin

/**
 * Custom Canvas view rendering the flagship A9X floating overlay emblem:
 * - Full-perimeter atmospheric RGB / Sovereign gold aura & breathing edge lighting
 * - Dual counter-rotating luminous crown arcs & orbiting perimeter sparks
 * - Continuously spinning multi-color metallic/RGB sweep bezel
 * - Sculpted gradient obsidian core with upper glass specular dome & metallic inner rim
 * - Periodic swirling & gracefully swaying luminous light droplets cascading downward
 */
class A9XFloatingBubbleView(context: Context) : View(context) {

  private val density = context.resources.displayMetrics.density
  private fun dpF(v: Float): Float = v * density
  private fun spF(v: Float): Float = v * context.resources.displayMetrics.scaledDensity

  val bubbleWidthPx: Int = dpF(74f).toInt()
  val bubbleHeightPx: Int = dpF(98f).toInt()
  private val ringOuterRadiusPx: Float = dpF(26.5f)
  private val ringStrokePx: Float = dpF(4.6f)
  private val centerYOffsetPx: Float = dpF(37f)

  private var isVipMode: Boolean = false
  private var isDimmedMode: Boolean = false
  private var runnerStatus: RunnerStatus = RunnerStatus.IDLE

  private var spinAngle: Float = 0f
  private var rainPhase: Float = 0f
  private var isAttachedAndVisible: Boolean = false

  private val sweepMatrix = Matrix()
  private val crownRect = RectF()
  private val outerOrbitRect = RectF()
  private val glassDomeRect = RectF()
  private val dropletTrailPath = Path()

  private var ringShader: SweepGradient? = null
  private var vipRingShader: SweepGradient? = null
  private var crownShader: SweepGradient? = null
  private var vipCrownShader: SweepGradient? = null
  private var outerHaloShader: RadialGradient? = null
  private var vipHaloShader: RadialGradient? = null
  private var discBodyShader: LinearGradient? = null
  private var glassDomeShader: LinearGradient? = null
  private var shaderCx: Float = -1f
  private var shaderCy: Float = -1f

  private val ringGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
  }
  private val outerEdgeGlowPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeCap = Paint.Cap.ROUND
  }
  private val ringPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeCap = Paint.Cap.ROUND
  }
  private val crownArcPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeCap = Paint.Cap.ROUND
    strokeWidth = dpF(1.75f)
  }
  private val outerAuraPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val innerDiscPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val glassDomePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val innerBevelPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeWidth = dpF(1.25f)
  }
  private val a9xTextPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    textAlign = Paint.Align.CENTER
    textSize = spF(14.2f)
    letterSpacing = 0.05f
    typeface = try {
      ResourcesCompat.getFont(context, R.font.space_grotesk) ?: Typeface.DEFAULT_BOLD
    } catch (_: Exception) {
      Typeface.DEFAULT_BOLD
    }
  }
  private val dotHaloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val dotPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val dotCorePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
    color = Color.parseColor("#DDFFFFFF")
  }
  private val dropletTrailPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.STROKE
    strokeCap = Paint.Cap.ROUND
    strokeJoin = Paint.Join.ROUND
  }
  private val dropletHaloPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val dropletTipPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
  }
  private val sparkCorePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
    style = Paint.Style.FILL
    color = Color.WHITE
  }

  private val spinAnimator = ValueAnimator.ofFloat(0f, 360f).apply {
    duration = 2600L
    repeatCount = ValueAnimator.INFINITE
    repeatMode = ValueAnimator.RESTART
    interpolator = LinearInterpolator()
    addUpdateListener { anim ->
      spinAngle = anim.animatedValue as Float
      invalidate()
    }
  }

  private val rainAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
    duration = 5600L
    repeatCount = ValueAnimator.INFINITE
    repeatMode = ValueAnimator.RESTART
    interpolator = LinearInterpolator()
    addUpdateListener { anim ->
      rainPhase = anim.animatedValue as Float
      invalidate()
    }
  }

  init {
    isClickable = true
    isFocusable = false
  }

  fun setVipMode(vip: Boolean) {
    if (isVipMode == vip) return
    isVipMode = vip
    spinAnimator.duration = if (vip) 1950L else 2600L
    updateAnimatorsState()
    invalidate()
  }

  fun setDimmed(dimmed: Boolean) {
    if (isDimmedMode == dimmed) return
    isDimmedMode = dimmed
    updateAnimatorsState()
    invalidate()
  }

  fun setStatus(status: RunnerStatus) {
    if (runnerStatus == status) return
    runnerStatus = status
    invalidate()
  }

  fun resumeAnim() {
    isAttachedAndVisible = true
    updateAnimatorsState()
  }

  fun pauseAnim() {
    isAttachedAndVisible = false
    spinAnimator.pause()
    rainAnimator.pause()
  }

  private fun updateAnimatorsState() {
    if (!isAttachedAndVisible || visibility != VISIBLE) {
      spinAnimator.pause()
      rainAnimator.pause()
      return
    }
    if (!spinAnimator.isStarted) {
      spinAnimator.start()
    } else if (spinAnimator.isPaused) {
      spinAnimator.resume()
    }
    if (!rainAnimator.isStarted) {
      rainAnimator.start()
    } else if (rainAnimator.isPaused) {
      rainAnimator.resume()
    }
  }

  override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
    setMeasuredDimension(bubbleWidthPx, bubbleHeightPx)
  }

  override fun onAttachedToWindow() {
    super.onAttachedToWindow()
    isAttachedAndVisible = visibility == VISIBLE
    updateAnimatorsState()
  }

  override fun onDetachedFromWindow() {
    isAttachedAndVisible = false
    spinAnimator.cancel()
    rainAnimator.cancel()
    super.onDetachedFromWindow()
  }

  override fun onVisibilityChanged(changedView: View, visibility: Int) {
    super.onVisibilityChanged(changedView, visibility)
    isAttachedAndVisible = visibility == VISIBLE && isAttachedToWindow
    updateAnimatorsState()
  }

  private fun ensureShaders(cx: Float, cy: Float) {
    if (shaderCx == cx && shaderCy == cy && ringShader != null) return
    shaderCx = cx
    shaderCy = cy

    val standardColors = intArrayOf(
      Color.parseColor("#00E5FF"),
      Color.parseColor("#00F59B"),
      Color.parseColor("#FBBF24"),
      Color.parseColor("#EC4899"),
      Color.parseColor("#A855F7"),
      Color.parseColor("#00E5FF"),
    )
    ringShader = SweepGradient(cx, cy, standardColors, null)

    val vipColors = intArrayOf(
      Color.parseColor("#FFF0B8"),
      Color.parseColor("#FFD166"),
      Color.parseColor("#00F59B"),
      Color.parseColor("#00E5FF"),
      Color.parseColor("#A855F7"),
      Color.parseColor("#EC4899"),
      Color.parseColor("#FFF0B8"),
    )
    vipRingShader = SweepGradient(cx, cy, vipColors, null)

    val crownColors = intArrayOf(
      Color.parseColor("#EE00E5FF"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#CC00F59B"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#DDFFFFFF"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#EE00E5FF"),
    )
    crownShader = SweepGradient(cx, cy, crownColors, null)

    val vipCrownColors = intArrayOf(
      Color.parseColor("#FFFFE599"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#DD00E5FF"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#DDFF6EC7"),
      Color.parseColor("#00FFFFFF"),
      Color.parseColor("#FFFFE599"),
    )
    vipCrownShader = SweepGradient(cx, cy, vipCrownColors, null)

    val auraRadius = ringOuterRadiusPx + dpF(10f)
    outerHaloShader = RadialGradient(
      cx,
      cy,
      auraRadius,
      intArrayOf(
        Color.parseColor("#8C00E5FF"),
        Color.parseColor("#5400F59B"),
        Color.parseColor("#2A8B5CF6"),
        Color.TRANSPARENT,
      ),
      floatArrayOf(0.45f, 0.68f, 0.86f, 1f),
      Shader.TileMode.CLAMP,
    )
    vipHaloShader = RadialGradient(
      cx,
      cy,
      auraRadius,
      intArrayOf(
        Color.parseColor("#B5FFD166"),
        Color.parseColor("#6E00E5FF"),
        Color.parseColor("#34EC4899"),
        Color.TRANSPARENT,
      ),
      floatArrayOf(0.44f, 0.66f, 0.85f, 1f),
      Shader.TileMode.CLAMP,
    )

    val innerRadius = ringOuterRadiusPx - ringStrokePx + dpF(0.6f)
    discBodyShader = LinearGradient(
      cx,
      cy - innerRadius,
      cx,
      cy + innerRadius,
      intArrayOf(
        Color.parseColor("#182338"),
        Color.parseColor("#0B111E"),
        Color.parseColor("#05080F"),
      ),
      floatArrayOf(0f, 0.52f, 1f),
      Shader.TileMode.CLAMP,
    )

    glassDomeShader = LinearGradient(
      cx,
      cy - innerRadius,
      cx,
      cy + dpF(2f),
      intArrayOf(
        Color.parseColor("#42FFFFFF"),
        Color.parseColor("#12FFFFFF"),
        Color.TRANSPARENT,
      ),
      floatArrayOf(0f, 0.65f, 1f),
      Shader.TileMode.CLAMP,
    )
  }

  override fun onDraw(canvas: Canvas) {
    super.onDraw(canvas)
    val cx = width / 2f
    val cy = centerYOffsetPx
    ensureShaders(cx, cy)

    val breath = 0.86f + 0.14f * sin(rainPhase * 4f * PI.toFloat())
    val dimScale = if (isDimmedMode) 0.72f else 1f

    // 1. Rich full-perimeter atmospheric glow halo around the entire side bubble
    outerAuraPaint.shader = if (isVipMode) vipHaloShader else outerHaloShader
    val baseAuraAlpha = when {
      isDimmedMode -> 155
      isVipMode -> 250
      runnerStatus == RunnerStatus.RUNNING -> 235
      else -> 210
    }
    outerAuraPaint.alpha = (baseAuraAlpha * breath).toInt().coerceIn(0, 255)
    canvas.drawCircle(cx, cy, ringOuterRadiusPx + dpF(9.5f), outerAuraPaint)

    // 2. Periodic swirling & swaying luminous droplets falling below the bubble
    drawSwirlingLightRain(canvas, cx, cy, dimScale)

    // 3. Soft continuous outer perimeter rim halo + counter-rotating crown light arcs
    val activeSweep = if (isVipMode) vipRingShader else ringShader
    if (activeSweep != null) {
      sweepMatrix.setRotate(spinAngle, cx, cy)
      activeSweep.setLocalMatrix(sweepMatrix)
    }

    val outerGlowRadius = ringOuterRadiusPx + dpF(2.2f)
    outerEdgeGlowPaint.shader = activeSweep
    outerEdgeGlowPaint.strokeWidth = dpF(if (isVipMode) 3.2f else 2.5f)
    outerEdgeGlowPaint.alpha = ((if (isVipMode) 150 else 118) * breath * dimScale).toInt().coerceIn(0, 255)
    canvas.drawCircle(cx, cy, outerGlowRadius, outerEdgeGlowPaint)

    val crownRadius = ringOuterRadiusPx + dpF(4.4f)
    crownRect.set(cx - crownRadius, cy - crownRadius, cx + crownRadius, cy + crownRadius)
    val cShader = if (isVipMode) vipCrownShader else crownShader
    if (cShader != null) {
      sweepMatrix.setRotate(-spinAngle * 0.85f, cx, cy)
      cShader.setLocalMatrix(sweepMatrix)
    }
    crownArcPaint.shader = cShader
    crownArcPaint.alpha = ((if (isVipMode) 235 else 195) * dimScale).toInt().coerceIn(0, 255)
    val arcSweep = if (isVipMode) 82f else 68f
    val baseAngle = -spinAngle * 0.85f
    canvas.drawArc(crownRect, baseAngle, arcSweep, false, crownArcPaint)
    canvas.drawArc(crownRect, baseAngle + 180f, arcSweep, false, crownArcPaint)

    // Tiny orbiting light sparks gliding continuously around the perimeter
    drawOrbitingPerimeterSparks(canvas, cx, cy, crownRadius, dimScale)

    // 4. Primary rotating metallic / RGB outer sweep bezel with luminous bloom
    val ringRadius = ringOuterRadiusPx - ringStrokePx * 0.5f
    ringGlowPaint.shader = activeSweep
    ringGlowPaint.strokeWidth = ringStrokePx + dpF(if (isVipMode) 5.2f else 4.0f)
    ringGlowPaint.alpha = ((if (isVipMode) 170 else 135) * breath * dimScale).toInt().coerceIn(0, 255)
    canvas.drawCircle(cx, cy, ringRadius, ringGlowPaint)

    ringPaint.shader = activeSweep
    ringPaint.strokeWidth = ringStrokePx
    ringPaint.alpha = if (isDimmedMode) 220 else 255
    canvas.drawCircle(cx, cy, ringRadius, ringPaint)

    // 5. Sculpted dark obsidian core disc + curved specular glass dome reflection
    val innerRadius = ringOuterRadiusPx - ringStrokePx + dpF(0.6f)
    innerDiscPaint.shader = discBodyShader
    canvas.drawCircle(cx, cy, innerRadius, innerDiscPaint)

    val domePad = dpF(2.2f)
    glassDomeRect.set(
      cx - innerRadius + domePad,
      cy - innerRadius + dpF(1.2f),
      cx + innerRadius - domePad,
      cy + dpF(2f),
    )
    glassDomePaint.shader = glassDomeShader
    canvas.drawOval(glassDomeRect, glassDomePaint)

    innerBevelPaint.color = if (isVipMode) {
      Color.parseColor("#AAFFE599")
    } else {
      Color.parseColor("#7700E5FF")
    }
    canvas.drawCircle(cx, cy, innerRadius - dpF(0.6f), innerBevelPaint)

    // 6. Crisp "A9X" emblem typography
    a9xTextPaint.color = if (isVipMode) Color.parseColor("#FBF3DC") else Color.parseColor("#F8FAFC")
    a9xTextPaint.setShadowLayer(
      dpF(if (isVipMode) 4f else 3f),
      0f,
      dpF(0.8f),
      if (isVipMode) Color.parseColor("#99FFD166") else Color.parseColor("#8800E5FF"),
    )
    val textMetrics = a9xTextPaint.fontMetrics
    val baselineAdjust = -(textMetrics.ascent + textMetrics.descent) / 2f
    canvas.drawText("A9X", cx, cy - dpF(4.2f) + baselineAdjust, a9xTextPaint)

    // 7. Jewel-cut status orb with glowing inner core
    val dotCenterY = cy + dpF(10.2f)
    val dotColor = when (runnerStatus) {
      RunnerStatus.ERROR -> Color.parseColor("#FB7185")
      RunnerStatus.RUNNING -> Color.parseColor("#34D399")
      else -> Color.parseColor("#FBBF24")
    }
    dotPaint.color = if (isVipMode && runnerStatus == RunnerStatus.IDLE) {
      Color.parseColor("#FFE599")
    } else {
      dotColor
    }
    val pulse = 0.88f + 0.24f * sin(rainPhase * (4f * PI.toFloat()))
    dotHaloPaint.color = dotPaint.color
    dotHaloPaint.alpha = if (isVipMode) 128 else 90
    canvas.drawCircle(cx, dotCenterY, dpF(5.8f) * pulse, dotHaloPaint)
    canvas.drawCircle(cx, dotCenterY, dpF(3.5f), dotPaint)
    canvas.drawCircle(cx - dpF(0.8f), dotCenterY - dpF(0.8f), dpF(1.25f), dotCorePaint)
  }

  private fun drawOrbitingPerimeterSparks(
    canvas: Canvas,
    cx: Float,
    cy: Float,
    orbitRadius: Float,
    dimScale: Float,
  ) {
    val sparkAngles = floatArrayOf(spinAngle, spinAngle + 120f, spinAngle + 240f)
    val sparkColors = if (isVipMode) {
      intArrayOf(
        Color.parseColor("#FFE599"),
        Color.parseColor("#00E5FF"),
        Color.parseColor("#EC4899"),
      )
    } else {
      intArrayOf(
        Color.parseColor("#00E5FF"),
        Color.parseColor("#00F59B"),
        Color.parseColor("#A855F7"),
      )
    }
    for (i in sparkAngles.indices) {
      val rad = Math.toRadians(sparkAngles[i].toDouble())
      val sx = cx + orbitRadius * cos(rad).toFloat()
      val sy = cy + orbitRadius * sin(rad).toFloat()
      val c = sparkColors[i]
      dropletHaloPaint.color = c
      dropletHaloPaint.alpha = (115f * dimScale).toInt().coerceIn(0, 255)
      canvas.drawCircle(sx, sy, dpF(3.6f), dropletHaloPaint)

      dropletTipPaint.color = c
      dropletTipPaint.alpha = (230f * dimScale).toInt().coerceIn(0, 255)
      canvas.drawCircle(sx, sy, dpF(1.65f), dropletTipPaint)

      sparkCorePaint.alpha = (200f * dimScale).toInt().coerceIn(0, 255)
      canvas.drawCircle(sx, sy, dpF(0.75f), sparkCorePaint)
    }
  }

  private data class SwirlingDropSpec(
    val phaseShift: Float,
    val startOrbitDeg: Float,
    val orbitSweepDeg: Float,
    val baseDriftDp: Float,
    val swayAmplitudeDp: Float,
    val swayCycles: Float,
    val swayPhaseRad: Float,
    val headColor: Int,
    val tailColor: Int,
  )

  private val swirlingDrops: List<SwirlingDropSpec> by lazy {
    listOf(
      SwirlingDropSpec(
        phaseShift = 0.00f,
        startOrbitDeg = 32f,
        orbitSweepDeg = 72f,
        baseDriftDp = -5.5f,
        swayAmplitudeDp = 8.5f,
        swayCycles = 1.65f,
        swayPhaseRad = 0.0f,
        headColor = Color.parseColor("#00E5FF"),
        tailColor = Color.parseColor("#00F59B"),
      ),
      SwirlingDropSpec(
        phaseShift = 0.23f,
        startOrbitDeg = 148f,
        orbitSweepDeg = -68f,
        baseDriftDp = 5.0f,
        swayAmplitudeDp = 9.0f,
        swayCycles = 1.8f,
        swayPhaseRad = 1.9f,
        headColor = Color.parseColor("#FFE599"),
        tailColor = Color.parseColor("#EC4899"),
      ),
      SwirlingDropSpec(
        phaseShift = 0.48f,
        startOrbitDeg = 60f,
        orbitSweepDeg = 55f,
        baseDriftDp = 0.5f,
        swayAmplitudeDp = 10.0f,
        swayCycles = 2.0f,
        swayPhaseRad = 3.2f,
        headColor = Color.parseColor("#00F59B"),
        tailColor = Color.parseColor("#00E5FF"),
      ),
      SwirlingDropSpec(
        phaseShift = 0.72f,
        startOrbitDeg = 122f,
        orbitSweepDeg = -58f,
        baseDriftDp = -3.0f,
        swayAmplitudeDp = 8.0f,
        swayCycles = 1.5f,
        swayPhaseRad = 4.6f,
        headColor = Color.parseColor("#F472B6"),
        tailColor = Color.parseColor("#A855F7"),
      ),
    )
  }

  private fun computeDropPosition(
    spec: SwirlingDropSpec,
    p: Float,
    cx: Float,
    cy: Float,
    maxFallTravel: Float,
    out: FloatArray,
  ) {
    val orbitRadius = ringOuterRadiusPx + dpF(2.6f)
    val swirlSplit = 0.28f
    if (p <= swirlSplit) {
      val st = (p / swirlSplit).coerceIn(0f, 1f)
      val deg = spec.startOrbitDeg + spec.orbitSweepDeg * st
      val rad = Math.toRadians(deg.toDouble())
      out[0] = cx + orbitRadius * cos(rad).toFloat()
      out[1] = cy + orbitRadius * sin(rad).toFloat()
    } else {
      val ft = ((p - swirlSplit) / (1f - swirlSplit)).coerceIn(0f, 1f)
      val detachDeg = spec.startOrbitDeg + spec.orbitSweepDeg
      val detachRad = Math.toRadians(detachDeg.toDouble())
      val startX = cx + orbitRadius * cos(detachRad).toFloat()
      val startY = cy + orbitRadius * sin(detachRad).toFloat()

      val swayEnvelope = sin(ft * PI.toFloat()).coerceAtLeast(0.28f)
      val swayX = sin(ft * spec.swayCycles * 2f * PI.toFloat() + spec.swayPhaseRad) *
        dpF(spec.swayAmplitudeDp) * swayEnvelope
      val smoothOffset = dpF(spec.baseDriftDp) * ft
      val fallY = maxFallTravel * (ft * 0.85f + ft * ft * 0.15f)

      out[0] = (startX + smoothOffset + swayX).coerceIn(dpF(5f), width - dpF(5f))
      out[1] = (startY + fallY).coerceAtMost(height - dpF(4f))
    }
  }

  private fun drawSwirlingLightRain(
    canvas: Canvas,
    cx: Float,
    cy: Float,
    dimScale: Float,
  ) {
    val maxFallTravel = (height - (cy + ringOuterRadiusPx) - dpF(4.5f)).coerceAtLeast(dpF(18f))
    val posScratch = FloatArray(2)
    val prevScratch = FloatArray(2)

    for (spec in swirlingDrops) {
      val localT = (rainPhase + spec.phaseShift) % 1f
      // Periodic active window (0.06..0.72) so droplets gracefully burst, swirl, and pause intermittently
      if (localT < 0.06f || localT > 0.72f) continue

      val p = (localT - 0.06f) / 0.66f
      val alphaFactor = when {
        p < 0.16f -> p / 0.16f
        p > 0.72f -> (1f - p) / 0.28f
        else -> 1f
      }.coerceIn(0f, 1f) * dimScale

      val headColor = if (isVipMode && spec.headColor == Color.parseColor("#00E5FF")) {
        Color.parseColor("#FFE599")
      } else {
        spec.headColor
      }

      // Draw curved swirling/swaying luminous comet tail from past positions along S-curve
      val segments = 6
      val trailWindow = 0.16f
      for (seg in 0 until segments) {
        val segEndFrac = seg.toFloat() / segments
        val segStartFrac = (seg + 1).toFloat() / segments
        val pEnd = (p - segEndFrac * trailWindow).coerceAtLeast(0f)
        val pStart = (p - segStartFrac * trailWindow).coerceAtLeast(0f)
        if (pEnd <= pStart) continue

        computeDropPosition(spec, pStart, cx, cy, maxFallTravel, prevScratch)
        computeDropPosition(spec, pEnd, cx, cy, maxFallTravel, posScratch)

        val segAlpha = ((1f - segEndFrac) * 205f * alphaFactor).toInt().coerceIn(0, 255)
        dropletTrailPaint.color = if (seg < 2) headColor else spec.tailColor
        dropletTrailPaint.alpha = segAlpha
        dropletTrailPaint.strokeWidth = dpF(2.5f - seg * 0.28f).coerceAtLeast(dpF(0.75f))
        dropletTrailPath.reset()
        dropletTrailPath.moveTo(prevScratch[0], prevScratch[1])
        dropletTrailPath.lineTo(posScratch[0], posScratch[1])
        canvas.drawPath(dropletTrailPath, dropletTrailPaint)
      }

      computeDropPosition(spec, p, cx, cy, maxFallTravel, posScratch)
      val hx = posScratch[0]
      val hy = posScratch[1]
      val tipAlpha = (245f * alphaFactor).toInt().coerceIn(0, 255)

      dropletHaloPaint.color = headColor
      dropletHaloPaint.alpha = (tipAlpha * 0.42f).toInt().coerceIn(0, 255)
      canvas.drawCircle(hx, hy, dpF(4.4f), dropletHaloPaint)

      dropletTipPaint.color = headColor
      dropletTipPaint.alpha = tipAlpha
      canvas.drawCircle(hx, hy, dpF(2.05f), dropletTipPaint)

      sparkCorePaint.alpha = (tipAlpha * 0.88f).toInt().coerceIn(0, 255)
      canvas.drawCircle(hx, hy, dpF(0.85f), sparkCorePaint)
    }

    // Periodic top rim shimmer gliding from left to right along upper arch
    val topT = (rainPhase + 0.31f) % 1f
    if (topT in 0.08f..0.42f) {
      val tp = (topT - 0.08f) / 0.34f
      val tAlpha = ((1f - abs(tp - 0.5f) * 2f) * 235f * dimScale).toInt().coerceIn(0, 255)
      val arcAngleDeg = -140f + tp * 100f
      val rad = Math.toRadians(arcAngleDeg.toDouble())
      val px = cx + (ringOuterRadiusPx + dpF(4.2f)) * cos(rad).toFloat()
      val py = cy + (ringOuterRadiusPx + dpF(4.2f)) * sin(rad).toFloat()
      val shimmerColor = if (isVipMode) Color.parseColor("#FFE599") else Color.parseColor("#00E5FF")
      dropletHaloPaint.color = shimmerColor
      dropletHaloPaint.alpha = (tAlpha * 0.45f).toInt()
      canvas.drawCircle(px, py, dpF(4.2f), dropletHaloPaint)
      dropletTipPaint.color = shimmerColor
      dropletTipPaint.alpha = tAlpha
      canvas.drawCircle(px, py, dpF(1.9f), dropletTipPaint)
    }
  }
}
