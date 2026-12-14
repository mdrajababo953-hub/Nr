package com.example.security

import android.content.Context
import android.os.Build
import com.example.BuildConfig
import com.example.R
import com.example.python.RuntimeVault
import java.security.MessageDigest

object NativeShieldBridge {

  @Volatile
  private var loaded: Boolean = false

  @Volatile
  private var loadAttempted: Boolean = false

  fun isRobolectricHost(): Boolean {
    return "robolectric".equals(Build.FINGERPRINT, ignoreCase = true)
  }

  private fun isNativeShieldPackaged(): Boolean {
    return BuildConfig.NATIVE_SHIELD_PACKAGED
  }

  @Synchronized
  fun ensureLoaded(): Boolean {
    if (isRobolectricHost()) return true
    if (!isNativeShieldPackaged()) {
      loaded = true
      return true
    }
    if (loaded) return true
    if (loadAttempted) return loaded
    loadAttempted = true
    loaded = try {
      System.loadLibrary("ariyan_shield")
      true
    } catch (_: Throwable) {
      false
    }
    return loaded
  }

  fun buildLanguageDigestInput(context: Context): String {
    val appCtx = context.applicationContext
    return listOf(
      appCtx.getString(R.string.app_name),
      appCtx.getString(R.string.crack_lock_badge),
      appCtx.getString(R.string.crack_lock_title),
      appCtx.getString(R.string.vip_dialog_badge),
      appCtx.getString(R.string.admin_login_badge),
      appCtx.getString(R.string.update_badge),
    ).joinToString("|")
  }

  fun verifyNativeShield(context: Context): Boolean {
    if (isRobolectricHost()) return true
    if (!ensureLoaded()) return false
    return try {
      val appCtx = context.applicationContext
      val lut = RuntimeVault.loadLutAssetBytes(appCtx)
      val pkgName = appCtx.packageName
      val appName = appCtx.getString(R.string.app_name)
      val modeToken = "VERCEL_NATIVE_V5"
      val adminEmail = RuntimeVault.resolveAdminEmail(appCtx)
      val langBundle = buildLanguageDigestInput(appCtx)
      if (!isNativeShieldPackaged()) {
        return PureShieldFallback.verifyIdentity(pkgName, appName, modeToken, adminEmail, langBundle, lut)
      }
      if (nativeProbe() != 0) return false
      if (nativeDeepAudit() != 0) return false
      nativeVerifyIdentity(pkgName, appName, modeToken, adminEmail, langBundle, lut)
    } catch (_: Throwable) {
      false
    }
  }

  fun unsealNativeEndpoints(appName: String, packageName: String, lut: ByteArray): Array<String>? {
    if (isRobolectricHost()) return null
    if (!ensureLoaded()) return null
    return try {
      if (!isNativeShieldPackaged()) {
        PureShieldFallback.unsealEndpoints(appName, packageName, lut)
      } else {
        nativeUnsealEndpoints(appName, packageName, lut)
      }
    } catch (_: Throwable) {
      null
    }
  }

  fun unsealNativeSlot(appName: String, packageName: String, lut: ByteArray, slotIdx: Int): ByteArray? {
    if (isRobolectricHost()) return null
    if (!ensureLoaded()) return null
    return try {
      if (!isNativeShieldPackaged()) {
        PureShieldFallback.unsealSlot(appName, packageName, lut, slotIdx)
      } else {
        nativeUnsealSlot(appName, packageName, lut, slotIdx)
      }
    } catch (_: Throwable) {
      null
    }
  }

  fun unsealNativeV7Master(
    appName: String,
    packageName: String,
    lut: ByteArray,
    kotlinShare: ByteArray,
  ): ByteArray? {
    if (isRobolectricHost()) return null
    if (!ensureLoaded()) return null
    if (lut.size != 4096 || kotlinShare.size != 32) return null
    return try {
      if (!isNativeShieldPackaged()) {
        PureShieldFallback.unsealV7Master(appName, packageName, lut, kotlinShare)
      } else {
        nativeUnsealV7Master(appName, packageName, lut, kotlinShare)
      }
    } catch (_: Throwable) {
      null
    }
  }

  internal fun verifyPureShieldFallbackForTest(context: Context): Boolean {
    val appCtx = context.applicationContext
    val lut = RuntimeVault.loadLutAssetBytes(appCtx)
    val pkgName = appCtx.packageName
    val appName = appCtx.getString(R.string.app_name)
    val adminEmail = RuntimeVault.resolveAdminEmail(appCtx)
    val langBundle = buildLanguageDigestInput(appCtx)
    return PureShieldFallback.verifyIdentity(
      pkgName = pkgName,
      appName = appName,
      modeToken = "VERCEL_NATIVE_V5",
      adminEmail = adminEmail,
      langBundle = langBundle,
      lut = lut,
    )
  }

  internal fun unsealPureEndpointsForTest(appName: String, packageName: String, lut: ByteArray): Array<String>? {
    return PureShieldFallback.unsealEndpoints(appName, packageName, lut)
  }

  internal fun unsealPureSlotForTest(appName: String, packageName: String, lut: ByteArray, slotIdx: Int): ByteArray? {
    return PureShieldFallback.unsealSlot(appName, packageName, lut, slotIdx)
  }

  internal fun unsealPureV7MasterForTest(
    appName: String,
    packageName: String,
    lut: ByteArray,
    kotlinShare: ByteArray,
  ): ByteArray? {
    return PureShieldFallback.unsealV7Master(appName, packageName, lut, kotlinShare)
  }

  /**
   * Pure-Kotlin cryptographic fallback used strictly when NDK toolchain was absent during build
   * (`BuildConfig.NATIVE_SHIELD_PACKAGED == false`, e.g., AI Studio cloud container builds).
   */
  private object PureShieldFallback {
    private val K_HASH_LUT = intArrayOf(0x44, 0x5A, 0xF4, 0x54, 0x0E, 0xA2, 0xF8, 0x90, 0x45, 0x29, 0xB6, 0x40, 0xC1, 0xC0, 0x23, 0x5B, 0x40, 0x17, 0xFD, 0x6A, 0x67, 0xB8, 0x25, 0xB2, 0x75, 0x7A, 0xD8, 0x45, 0xD2, 0x50, 0x42, 0x39)
    private val K_HASH_APP = intArrayOf(0xEB, 0xCB, 0x80, 0x88, 0x00, 0xEB, 0xF9, 0x26, 0xAD, 0x9C, 0x26, 0xE6, 0x7D, 0xDA, 0x2A, 0x57, 0x32, 0x62, 0x27, 0x4D, 0x99, 0x99, 0x67, 0x1B, 0x33, 0xBF, 0xA4, 0xC0, 0x2C, 0x0C, 0x73, 0x0C)
    private val K_HASH_PKG = intArrayOf(0x0F, 0x16, 0x0A, 0x84, 0x50, 0xE8, 0xBA, 0xE3, 0xD6, 0x07, 0x02, 0xAB, 0xDB, 0xD3, 0x3D, 0x0F, 0x9C, 0x38, 0xD4, 0xD5, 0xF9, 0x57, 0xB3, 0xCF, 0xD7, 0x6D, 0x55, 0x88, 0x51, 0x9F, 0x52, 0x49)
    private val K_HASH_ADM = intArrayOf(0x2C, 0x4E, 0x1B, 0xEF, 0x46, 0x43, 0xAB, 0x41, 0xEE, 0x30, 0x6A, 0x84, 0x5D, 0x3C, 0xA3, 0x3A, 0x50, 0x51, 0xCA, 0x5A, 0x99, 0x14, 0xF8, 0x62, 0x53, 0x79, 0x60, 0xAD, 0x76, 0xA2, 0xED, 0x63)
    private val K_HASH_LNG = intArrayOf(0x27, 0xA8, 0xC4, 0x5A, 0x42, 0x1E, 0x01, 0xF5, 0x49, 0xBB, 0x11, 0x9E, 0xCF, 0xFE, 0x4E, 0xBF, 0x5B, 0xF4, 0x22, 0xC2, 0xCB, 0x0C, 0x64, 0x79, 0xFF, 0x08, 0x26, 0x70, 0x5C, 0xA0, 0x7F, 0x10)
    private val K_HASH_CMB = intArrayOf(0x95, 0xDA, 0xED, 0x38, 0xCB, 0x8D, 0xAD, 0x42, 0x46, 0xE8, 0xD4, 0xA7, 0x34, 0x89, 0xAE, 0x98, 0x89, 0xA4, 0xA4, 0xF7, 0xD9, 0x58, 0x0D, 0x01, 0xCB, 0x5D, 0x08, 0xA5, 0x3A, 0x6C, 0x2F, 0x09)
    private val K_SEED = intArrayOf(0x57, 0xBA, 0x30, 0x3F, 0x85, 0xB0, 0x87, 0xE9, 0xE1, 0xB9, 0xAB, 0xC5, 0x2D, 0xA5, 0x25, 0x91, 0x5E, 0x23, 0xAF, 0xEA, 0xD8, 0xC6, 0x6B, 0xF5, 0x82, 0xB8, 0x7A, 0x16, 0x29, 0x5B, 0x51, 0xFE)
    private val K_P0 = intArrayOf(0x65, 0x4F, 0xEA, 0x3C, 0x31, 0xFA, 0xD7, 0x16, 0xFE, 0x6D, 0xC4, 0x57, 0x4B, 0x43, 0x4E, 0xDA, 0x0D, 0x2C, 0x3B, 0x13, 0x54, 0xB6, 0x18, 0x0E, 0x73, 0x9F, 0xB8, 0x0F, 0xC9, 0x0A, 0xA3, 0x79, 0xC6, 0x28, 0xD3, 0x6C, 0x75, 0x3E, 0x66, 0x81, 0x74, 0x40, 0xEB, 0x05, 0x59, 0x0D, 0x70, 0x60, 0xC6, 0x85, 0xBA, 0xBF, 0x68, 0x19, 0x02, 0xEC, 0x20, 0x56, 0xC2, 0x3E, 0x3B, 0x88, 0x18, 0xD1, 0x1A, 0x4A, 0x9D, 0xCF, 0xCA, 0x7D, 0xBA, 0x22, 0xE4, 0xF5, 0x4F, 0xE2, 0x21, 0x3A)
    private val K_P1 = intArrayOf(0x9A, 0x4F, 0x1C, 0xAB, 0x24, 0x79, 0x9E, 0x3E, 0xBF, 0x59, 0x4C, 0x08, 0x8B, 0x11, 0x25, 0x1F, 0xA0, 0x15, 0xA2, 0x2C, 0x1D, 0xE3, 0x0E, 0xA5, 0x2E, 0x79, 0x67, 0xA2, 0x6C, 0x43, 0xD3, 0x90, 0x48, 0x69, 0xA6, 0xF5, 0x2E, 0x2A, 0x96, 0xF8, 0x00, 0xFD, 0x32, 0xBE, 0xAB, 0x67, 0xE9, 0x34, 0xAF, 0x56, 0x17, 0xF1, 0x36, 0x0E, 0xE0, 0x07, 0x4A, 0xE5, 0x40, 0x34, 0x5D, 0x6B, 0x27, 0x4D, 0x29, 0xE8, 0x7D, 0x15, 0x68, 0xC1, 0xC6, 0x98, 0x89, 0x9B, 0xB1, 0x02, 0x8D, 0x9C, 0x8A, 0xD1)
    private val K_P2 = intArrayOf(0x04, 0x20, 0xE4, 0xFF, 0xA1, 0x57, 0x90, 0xE2, 0x42, 0x0D, 0xE1, 0x62, 0x66, 0xA7, 0x1C, 0xA2, 0x88, 0x4F, 0xA1, 0x52, 0xA6, 0x7E, 0x6A, 0x05, 0x4A, 0x37, 0xA1, 0x07, 0x3C, 0x97, 0x84, 0x5A, 0x92, 0xA1, 0xE1, 0x37, 0x46, 0x98, 0x9B, 0x36, 0x1C, 0xDF, 0xC8, 0xFD, 0xF3, 0xFB, 0xCE, 0xF3, 0x1D, 0x90, 0xCE, 0xD6, 0x36, 0xA8, 0x69, 0x7E, 0xB2, 0x36, 0x72, 0x67, 0x23, 0xF4, 0x95, 0x1A, 0x75, 0x0F, 0xEB)
    private val K_SA = intArrayOf(0x8C, 0xB5, 0x76, 0x08, 0x30, 0x79, 0xC0, 0xCE, 0x1E, 0x59, 0xBB, 0xAF, 0xA7, 0x0A, 0x4C, 0xCC)
    private val K_SV = intArrayOf(0x05, 0x57, 0x55, 0xC7, 0x62, 0xBB, 0x9D, 0xBE, 0x4F, 0xCF, 0x86, 0x9B, 0x30, 0xE1, 0x2B, 0x05, 0xE3, 0xDB, 0xA5, 0x18)
    private val K_VP = intArrayOf(0x16, 0x02, 0x46, 0x6A, 0xA4, 0x55, 0x64, 0x6C, 0xA0, 0xBE, 0xDC, 0xA5, 0xB6, 0xCB, 0xF3, 0x91, 0x3A, 0x7B, 0x2E, 0x8D, 0x90, 0x09, 0xD7, 0xE6, 0x62, 0x7B, 0xB3, 0xD8, 0xE6, 0xEF, 0x71, 0xAD)
    private val K_AP = intArrayOf(0x3C, 0x2A, 0xCC, 0xFF, 0x63, 0x80, 0xB2, 0x17, 0x94, 0x0B, 0xEB, 0x3E, 0x50, 0x79, 0x8E, 0xE7, 0x5A, 0xB0, 0x76, 0x99, 0x67, 0x8B, 0xBE, 0xDF, 0x64, 0xA7, 0xAF, 0xEB, 0x75, 0x83, 0x1C, 0x3D)
    private val K_V7_MAT = intArrayOf(0x3F, 0x06, 0xB4, 0x5D, 0x86, 0x4A, 0xB4, 0xDC, 0xE3, 0x67, 0x81, 0x66, 0x33, 0x87, 0xFC, 0x2D, 0x61, 0x1A, 0xB9, 0xEE, 0xB5, 0x6A, 0x25, 0x40, 0x98, 0x2C, 0xC1, 0xA0, 0x74, 0xEB, 0xD8, 0x89)
    private val K_HASH_V7_MK = intArrayOf(0x7C, 0x47, 0x1B, 0x79, 0x85, 0x11, 0x58, 0x27, 0xD3, 0x14, 0x2D, 0x12, 0xB1, 0xD9, 0xE5, 0xB5, 0x3A, 0x55, 0xF3, 0x78, 0x01, 0x8D, 0xB6, 0xCA, 0xC5, 0xCC, 0xD9, 0x71, 0x75, 0x56, 0xD0, 0xE2)
    private val K_VAULT_FILE = intArrayOf(0xE5, 0x21, 0xA4, 0xCF, 0x2D, 0xC1, 0x06, 0x6A, 0x12, 0xEA, 0xC4)
    private val K_ADM_EMAIL = intArrayOf(0x6E, 0x54, 0x0B, 0x28, 0xCB, 0xB2, 0xBC, 0xD0, 0x44, 0x0D, 0x7D, 0x92, 0x0D, 0x4F, 0x4B, 0x6D, 0x90, 0x55, 0x5E, 0x90, 0x55, 0x52, 0x50, 0xF8)
    private val K_RW_LOGIN = intArrayOf(0x34, 0x4E, 0x0A, 0x92, 0x52, 0x87, 0x7D, 0xD8, 0x1A, 0xDD, 0x14, 0x2C, 0x36, 0xEE, 0xCD, 0x3E, 0x3B, 0x12, 0x64, 0xEA, 0xC1, 0x6D, 0xA8, 0x01, 0xE7)
    private val K_RW_TOKENS = intArrayOf(0x96, 0x97, 0xCA, 0xF4, 0xEF, 0xFD, 0xFB, 0x8B, 0xA8, 0xCA, 0x7F, 0x3E, 0xD3, 0x11, 0x67, 0xA1, 0x2F, 0x4C, 0x89, 0x99, 0x02, 0xFA, 0x64, 0xE7, 0x96, 0xC3, 0x77, 0x5A, 0x3B, 0xDA, 0xDB, 0x64, 0xC0, 0x51)
    private val K_RW_GQL = intArrayOf(0x4A, 0xC4, 0xB0, 0xE6, 0x64, 0x75, 0x47, 0x9B, 0x9A, 0x2B, 0x33, 0xFA, 0x9F, 0xED, 0x33, 0x9D, 0xDB, 0x86, 0x8A, 0xAE, 0x96, 0x17, 0xBE, 0xD3, 0x2D, 0x5B, 0x05, 0x66, 0x43, 0x0B, 0x8A, 0x18, 0xB1, 0x98, 0x5F, 0xDF, 0xAF, 0xA1, 0xB8, 0x55)

    private fun unmask(src: IntArray, salt: Int): ByteArray {
      val dst = ByteArray(src.size)
      for (i in src.indices) {
        val s = (src[i] - ((i * 13) and 0xFF)) and 0xFF
        dst[i] = (s xor ((salt + i * 37) and 0xFF)).toByte()
      }
      return dst
    }

    private fun sha256(bytes: ByteArray): ByteArray =
      MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun ctEqMasked(actual: ByteArray, masked: IntArray, salt: Int): Boolean {
      val expected = unmask(masked, salt)
      val ok = MessageDigest.isEqual(actual, expected)
      expected.fill(0)
      return ok
    }

    private fun verifyLutAndApp(appName: String, pkgName: String, lut: ByteArray): Boolean {
      if (lut.size != 4096) return false
      val hLut = sha256(lut)
      val hApp = sha256(appName.toByteArray(Charsets.UTF_8))
      val hPkg = sha256(pkgName.toByteArray(Charsets.UTF_8))
      return ctEqMasked(hLut, K_HASH_LUT, 0x4B) &&
        ctEqMasked(hApp, K_HASH_APP, 0x5C) &&
        ctEqMasked(hPkg, K_HASH_PKG, 0x6D)
    }

    private fun deriveMaster(appName: String, pkgName: String): ByteArray {
      val seed = unmask(K_SEED, 0xB3)
      val prefix = "$appName::$pkgName::".toByteArray(Charsets.UTF_8)
      val md = MessageDigest.getInstance("SHA-256")
      md.update(prefix)
      md.update(seed)
      seed.fill(0)
      return md.digest()
    }

    private fun decodeSlot(
      master: ByteArray,
      lut: ByteArray,
      idx: Int,
      maskedRev: IntArray,
      arrSalt: Int,
    ): ByteArray {
      val rev = unmask(maskedRev, arrSalt)
      val n = rev.size
      val subIn = ByteArray(34)
      System.arraycopy(master, 0, subIn, 0, 32)
      subIn[32] = (idx and 0xFF).toByte()
      subIn[33] = ((idx * 31 + 7) and 0xFF).toByte()
      val subKey = sha256(subIn)
      subIn.fill(0)

      val out = ByteArray(n)
      for (i in 0 until n) {
        val v = rev[n - 1 - i].toInt() and 0xFF
        val shift = (i * 19 + idx * 11) and 0xFF
        val x = (v - shift) and 0xFF
        val keyByte = subKey[i % 32].toInt() and 0xFF
        val mIdx = (idx * 7 + i * 3) % 32
        val lutIdx = ((master[mIdx].toInt() and 0xFF) * 17 + i * 131 + idx * 59) and 0xFFF
        out[i] = (x xor keyByte xor (lut[lutIdx].toInt() and 0xFF)).toByte()
      }
      rev.fill(0)
      subKey.fill(0)
      return out
    }

    fun verifyIdentity(
      pkgName: String,
      appName: String,
      modeToken: String,
      adminEmail: String,
      langBundle: String,
      lut: ByteArray,
    ): Boolean {
      if (!verifyLutAndApp(appName, pkgName, lut)) return false
      if (modeToken != "VERCEL_NATIVE_V5") return false
      val hAdm = sha256(adminEmail.toByteArray(Charsets.UTF_8))
      val hLng = sha256(langBundle.toByteArray(Charsets.UTF_8))
      return ctEqMasked(hAdm, K_HASH_ADM, 0x8F) &&
        ctEqMasked(hLng, K_HASH_LNG, 0x9A)
    }

    fun unsealEndpoints(appName: String, pkgName: String, lut: ByteArray): Array<String>? {
      if (!verifyLutAndApp(appName, pkgName, lut)) return null
      val master = deriveMaster(appName, pkgName)
      return try {
        val e0 = String(decodeSlot(master, lut, 0, K_P0, 0xC5), Charsets.UTF_8)
        val e1 = String(decodeSlot(master, lut, 1, K_P1, 0xD7), Charsets.UTF_8)
        val e2 = String(decodeSlot(master, lut, 2, K_P2, 0xE9), Charsets.UTF_8)
        val hCmb = sha256("$e0|$e1|$e2".toByteArray(Charsets.UTF_8))
        if (!ctEqMasked(hCmb, K_HASH_CMB, 0xA1)) null else arrayOf(e0, e1, e2)
      } finally {
        master.fill(0)
      }
    }

    fun unsealSlot(appName: String, pkgName: String, lut: ByteArray, slotIdx: Int): ByteArray? {
      if (!verifyLutAndApp(appName, pkgName, lut)) return null
      val master = deriveMaster(appName, pkgName)
      return try {
        when (slotIdx) {
          3 -> decodeSlot(master, lut, 3, K_SA, 0xF1)
          5 -> decodeSlot(master, lut, 5, K_SV, 0x2B)
          7 -> decodeSlot(master, lut, 7, K_VP, 0x67)
          9 -> decodeSlot(master, lut, 9, K_AP, 0xD3)
          15 -> decodeSlot(master, lut, 15, K_VAULT_FILE, 0x37)
          16 -> decodeSlot(master, lut, 16, K_ADM_EMAIL, 0x71)
          17 -> decodeSlot(master, lut, 17, K_RW_LOGIN, 0x93)
          18 -> decodeSlot(master, lut, 18, K_RW_TOKENS, 0xB9)
          19 -> decodeSlot(master, lut, 19, K_RW_GQL, 0xDF)
          else -> null
        }
      } finally {
        master.fill(0)
      }
    }

    private fun sboxV7(x: Int): Int {
      val a = (x * 167 + 93) and 0xFF
      val b = (((a shl 3) or (a ushr 5)) and 0xFF) xor 0x5A
      return (b * 73 + 19) and 0xFF
    }

    fun unsealV7Master(
      appName: String,
      pkgName: String,
      lut: ByteArray,
      kotlinShare: ByteArray,
    ): ByteArray? {
      if (lut.size != 4096 || kotlinShare.size != 32) return null
      if (!verifyLutAndApp(appName, pkgName, lut)) return null
      val master = deriveMaster(appName, pkgName)
      val slot9 = decodeSlot(master, lut, 9, K_AP, 0xD3)
      val slot13 = decodeSlot(master, lut, 13, K_V7_MAT, 0xE7)
      try {
        if (slot9.size != 32 || slot13.size != 32) return null
        val state = IntArray(32)
        for (i in 0 until 32) {
          state[i] = (slot9[i].toInt() and 0xFF) xor
            (slot13[(i * 5 + 3) % 32].toInt() and 0xFF) xor
            (kotlinShare[i].toInt() and 0xFF) xor
            (lut[(i * 101 + 7) and 0xFFF].toInt() and 0xFF)
        }
        for (r in 0 until 4) {
          for (i in 0 until 32) {
            val mix = (state[i] +
              (slot13[(i + r * 7) % 32].toInt() and 0xFF) +
              ((r * 41 + i * 19) and 0xFF)) and 0xFF
            val sub = sboxV7(mix)
            state[i] = (((sub shl 3) or (sub ushr 5)) and 0xFF) xor
              (kotlinShare[(i + r * 3) % 32].toInt() and 0xFF)
          }
        }
        val stateBytes = ByteArray(32) { state[it].toByte() }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(stateBytes)
        md.update(slot13)
        md.update(master)
        md.update(byteArrayOf('A'.code.toByte(), '9'.code.toByte(), 'X'.code.toByte(), '_'.code.toByte(), 'V'.code.toByte(), '7'.code.toByte(), '_'.code.toByte(), 'M'.code.toByte(), 'K'.code.toByte()))
        val v7mk = md.digest()
        state.fill(0)
        stateBytes.fill(0)
        return if (!ctEqMasked(sha256(v7mk), K_HASH_V7_MK, 0xA9)) {
          v7mk.fill(0)
          null
        } else {
          v7mk
        }
      } finally {
        master.fill(0)
        slot9.fill(0)
        slot13.fill(0)
      }
    }
  }

  @JvmStatic
  private external fun nativeProbe(): Int

  @JvmStatic
  private external fun nativeDeepAudit(): Int

  @JvmStatic
  private external fun nativeVerifyIdentity(
    pkgName: String,
    appName: String,
    modeToken: String,
    adminEmail: String,
    langBundle: String,
    lutBytes: ByteArray,
  ): Boolean

  @JvmStatic
  private external fun nativeUnsealEndpoints(
    appName: String,
    pkgName: String,
    lutBytes: ByteArray,
  ): Array<String>?

  @JvmStatic
  private external fun nativeUnsealSlot(
    appName: String,
    pkgName: String,
    lutBytes: ByteArray,
    slotIdx: Int,
  ): ByteArray?

  @JvmStatic
  private external fun nativeUnsealV7Master(
    appName: String,
    pkgName: String,
    lutBytes: ByteArray,
    kotlinShare: ByteArray,
  ): ByteArray?
}
