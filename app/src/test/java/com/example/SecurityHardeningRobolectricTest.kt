package com.example

import android.content.Context
import android.os.SystemClock
import androidx.test.core.app.ApplicationProvider
import com.example.firebase.GlobalAppConfigRecord
import com.example.firebase.LocalVipVaultStore
import com.example.network.VercelApiClient
import com.example.network.VercelApiGenerator
import com.example.python.IntegrityGuard
import com.example.python.PackageInstallStatus
import com.example.python.PyLockCipher
import com.example.python.PythonRuntimeManager
import com.example.python.RuntimeVault
import com.example.security.NativeShieldBridge
import java.io.File
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class SecurityHardeningRobolectricTest {

  private fun loadCyberLut(context: Context): ByteArray {
    return RuntimeVault.loadLutAssetBytes(context)
  }

  @Test
  fun `runtime vault transport seal and unseal binds aad to slot kind version and app identity`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val lut = loadCyberLut(context)

    val freeBlob = RuntimeVault.sealArchiveSecretWithLut(
      appName = "ARIYAN GLORY PRO",
      packageName = "com.aistudio.pyrunner.kxqzmp",
      lut = lut,
      slotId = "free_slot",
      kind = "FREE",
      vaultVersion = 3L,
      plaintextSecret = "FreePass_#991",
    )
    assertNotNull(freeBlob)
    assertFalse(freeBlob!!.contains("FreePass_#991"))

    assertEquals(
      "FreePass_#991",
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )

    // Mismatched AAD or app identity must reject decryption
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "other_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "VIP",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 2L,
        encryptedBlobB64 = freeBlob,
      ),
    )
    assertNull(
      RuntimeVault.unsealArchiveSecretWithLut(
        appName = "Fake Clone",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
        slotId = "free_slot",
        kind = "FREE",
        vaultVersion = 3L,
        encryptedBlobB64 = freeBlob,
      ),
    )
  }

  @Test
  fun `local vip vault store enforces 30 day cap, purges device password caches, and keeps secrets outside shared prefs`() {
    assertEquals(720L, LocalVipVaultStore.MAX_VIP_HOURS)
    val context = ApplicationProvider.getApplicationContext<Context>()
    val vaultDir = File(context.noBackupFilesDir, ".a9/.k").apply { mkdirs() }
    val legacyFreeSlot = File(vaultDir, "f_s5.bin").apply { writeText("legacy_free_secret") }
    val legacyVipSlot = File(vaultDir, "v_s5.bin").apply { writeText("legacy_vip_secret") }
    assertTrue(legacyFreeSlot.exists())
    assertTrue(legacyVipSlot.exists())

    val store = LocalVipVaultStore(context)
    // Passwords stay server-only; any legacy on-device slots must be purged on init
    assertFalse(legacyFreeSlot.exists())
    assertFalse(legacyVipSlot.exists())

    val deviceId = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    val now = System.currentTimeMillis()
    val forgedExpiry = now + 31249L * 24L * 3_600_000L // Forged 31249d crack attempt
    val saved = store.saveVipGrant(
      deviceId = deviceId,
      keyId = "ARIYAN-TEST-KEY1",
      redeemedAtMs = now,
      expiresAtMs = forgedExpiry,
      durationHours = 749_976L,
      serverClockOffsetMs = 0L,
      anchorServerMs = now,
      anchorElapsedMs = SystemClock.elapsedRealtime(),
    )

    assertEquals(LocalVipVaultStore.MAX_VIP_HOURS, saved.durationHours)
    assertTrue(saved.expiresAtMs - now <= LocalVipVaultStore.MAX_VIP_HOURS * 3_600_000L + 60_000L)

    val loaded = store.loadValidVipGrant(deviceId)
    assertNotNull(loaded)
    assertEquals(LocalVipVaultStore.MAX_VIP_HOURS, loaded!!.durationHours)

    // SharedPreferences must never contain plaintext grant keys
    val prefs = context.getSharedPreferences("vip_grant_v5_prefs", Context.MODE_PRIVATE)
    val allEntries = prefs.all.toString()
    assertFalse(allEntries.contains("ARIYAN-TEST-KEY1"))

    // Quota protection TTLs must remain 2.5h (9,000,000 ms) to prevent daily Spark quota exhaustion
    assertEquals(9_000_000L, LocalVipVaultStore.CONFIG_TTL_MS)
    assertEquals(9_000_000L, LocalVipVaultStore.POST_TTL_MS)
    assertEquals(9_000_000L, LocalVipVaultStore.BLOCKED_TTL_MS)
    assertTrue(LocalVipVaultStore.USER_CHECKIN_TTL_MS >= 24L * 3_600_000L)

    // Armed Vercel fallback persists monotonically and ignores blank overwrites
    store.saveGlobalConfig(
      com.example.firebase.GlobalAppConfigRecord(
        vercelApiUrl = "https://ariyan-shield.vercel.app/api/v5",
        vercelCertPins = "pin123",
      ),
    )
    store.saveGlobalConfig(com.example.firebase.GlobalAppConfigRecord())
    val (armedUrl, armedPins) = store.loadArmedVercelEndpoint()
    assertEquals("https://ariyan-shield.vercel.app/api/v5", armedUrl)
    assertEquals("pin123", armedPins)
  }

  @Test
  fun `pylock cipher encrypts to PYLOCK01 loader, decrypts in RAM, and rejects wrong password`() {
    val originalSource = """
      # -*- coding: utf-8 -*-
      def greet(name):
          return f"স্বাগতম {name}!"

      if __name__ == "__main__":
          print(greet("ARIYAN"))
    """.trimIndent() + "\n"

    val loaderScript = PyLockCipher.encryptToLoaderScript(
      sourceText = originalSource,
      password = "MyStrong#VipPassword2026",
    )

    assertTrue(PyLockCipher.isPyLockScript(loaderScript))
    assertFalse(loaderScript.contains("MyStrong#VipPassword2026"))
    assertFalse(loaderScript.contains("def greet"))
    assertTrue(loaderScript.contains("PYLOCK01"))

    val unlocked = PyLockCipher.tryUnlockLoader(loaderScript, "MyStrong#VipPassword2026")
    assertEquals(originalSource, unlocked)

    val wrong = PyLockCipher.tryUnlockLoader(loaderScript, "WrongPassword123")
    assertNull(wrong)
  }

  @Test
  fun `integrity guard tamper lock persists and clears cleanly`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)

    IntegrityGuard.triggerPermanentCrackBlock(context, "TEST_TAMPER_DETECTED")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertFalse(IntegrityGuard.isServerSyncedLockOnly(context))
    assertNotNull(IntegrityGuard.permanentLockReason.value)
    assertEquals("TEST_TAMPER_DETECTED", IntegrityGuard.getPendingTamperReport(context)?.first)

    // Admin unblock only clears server-synced locks, never raw local tamper locks unless cleared explicitly
    IntegrityGuard.clearServerSyncedLockOnUnblock(context)
    assertTrue(IntegrityGuard.isTamperLocked(context))

    IntegrityGuard.clearTamperLockForRobolectric(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)
    assertNull(IntegrityGuard.getPendingTamperReport(context))

    // Server-synced ban lock on clean APK reinstall clears when Admin unblocks device
    IntegrityGuard.triggerServerBanLock(context, "SERVER_BAN_ACTIVE")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertTrue(IntegrityGuard.isServerSyncedLockOnly(context))
    IntegrityGuard.clearServerSyncedLockOnUnblock(context)
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)
  }

  @Test
  fun `vercel api client normalizes urls and round-trips ephemeral aes-gcm envelope`() {
    assertEquals(
      "https://ariyan-shield.vercel.app/api/v5",
      VercelApiClient.normalizeVercelEndpoint("http://ariyan-shield.vercel.app"),
    )
    assertEquals(
      "https://ariyan-shield.vercel.app/api/v5",
      VercelApiClient.normalizeVercelEndpoint("https://ariyan-shield.vercel.app/api/v5/"),
    )
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://localhost/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://192.168.1.50/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://172.16.0.1/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://169.254.169.254/api/v5"))
    assertEquals("", VercelApiClient.normalizeVercelEndpoint("https://[::1]/api/v5"))

    val hmac = VercelApiGenerator.generateHexSecret(32)
    val nonce = VercelApiClient.generateNonceHex(16)
    val ts = 1770000000000L
    val deviceId = "device_abc123"
    val key = VercelApiClient.deriveEphemeralResponseKey(hmac, nonce, ts, deviceId)
    val aad = "$nonce|$ts|$deviceId|VIP"
    val (iv, ct, tag) = VercelApiClient.encryptEphemeralEnvelope(key, "SuperSecretZipPass!#5", aad)

    assertEquals(
      "SuperSecretZipPass!#5",
      VercelApiClient.decryptEphemeralEnvelope(key, iv, ct, tag, aad),
    )
    assertNull(
      VercelApiClient.decryptEphemeralEnvelope(key, iv, ct, tag, "$nonce|$ts|$deviceId|FREE"),
    )
  }

  @Test
  fun `vercel api generator produces valid v5 handler, config, and env checklist`() {
    val hmac = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    val reqPass = "ReqPass@V5Shield99"
    val adminSecret = "AdminSecret#V5Shield"
    val masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    val adminEmail = "owner@example.com"

    val js = VercelApiGenerator.generateApiHandlerJs(
      adminEmail = adminEmail,
      hmacSecret = hmac,
      requestPass = reqPass,
      adminSecret = adminSecret,
      masterKey = masterKey,
    )
    assertTrue(js.contains("const MIN_VERSION_CODE = 5"))
    assertTrue(js.contains("const GATEWAY_REV = 5"))
    assertEquals(5, VercelApiClient.REQUIRED_GATEWAY_REV)
    assertTrue(js.contains("VERCEL_PURE"))
    assertTrue(js.contains("kvGetJson"))
    assertTrue(js.contains("kvSetJson"))
    assertTrue(js.contains("memStore"))
    assertTrue(js.contains("DEFAULT_ADMIN_PASS_HASH"))
    assertTrue(js.contains("ensureDefaultAdminAuth"))
    assertTrue(js.contains("resolveRuntimeConfig"))
    assertTrue(js.contains("renderBuiltInAdminHtml"))
    assertTrue(js.contains("op === 'admin-login'"))
    assertTrue(js.contains("op === 'admin-verify-session'"))
    assertTrue(js.contains("op === 'admin-change-password'"))
    assertTrue(js.contains("op === 'panel-status'"))
    assertTrue(js.contains("op === 'panel-action'"))
    assertTrue(js.contains("op === 'checkin'"))
    assertTrue(js.contains("op === 'verify-run'"))
    assertTrue(js.contains("op === 'report-crack'"))
    assertTrue(js.contains("op === 'push-config'"))
    assertTrue(js.contains("resolveActiveRemoteNotif"))
    assertTrue(js.contains("resolveAppSyncBundle"))
    assertTrue(js.contains("validateVipAccessForDevice"))
    assertTrue(js.contains("V5_SYNC|"))
    assertTrue(js.contains("V5_CHECKIN_RESP|"))
    assertTrue(js.contains("signNotifBundle"))
    assertTrue(js.contains("cNotifTitle"))
    assertTrue(js.contains("cNotifMsg"))
    assertTrue(js.contains("deviceRegistry"))
    assertTrue(js.contains("crackRegistry"))
    assertTrue(js.contains("(3s/50m Enforced)"))
    assertFalse(js.contains("firestore.googleapis.com"))
    // Secrets are XOR-masked rather than emitted as raw plaintext strings
    assertFalse(js.contains(adminEmail))
    assertFalse(js.contains(hmac))
    assertFalse(js.contains(reqPass))
    assertFalse(js.contains(adminSecret))
    assertFalse(js.contains(masterKey))

    val vercelJson = VercelApiGenerator.generateVercelJson()
    assertTrue(vercelJson.contains("api/v5.js"))

    val env = VercelApiGenerator.generateEnvChecklist(
      hmacSecret = "hmac1234",
      requestPass = "reqpass",
      adminSecret = "adminsec",
      masterKey = "masterkey",
      adminEmail = adminEmail,
    )
    assertTrue(env.contains("ARIYAN_HMAC_SECRET=hmac1234"))
    assertTrue(env.contains("ARIYAN_VAULT_MASTER_KEY=masterkey"))
    assertTrue(env.contains("ARIYAN_ADMIN_EMAIL=$adminEmail"))
  }

  @Test
  fun `builtin gateway passport derives identical credentials deterministically per admin email`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val first = RuntimeVault.resolveBuiltinGatewaySecrets(
      context = context,
      adminEmail = "mdrajababof239@gmail.com",
    )
    val second = RuntimeVault.resolveBuiltinGatewaySecrets(
      context = context,
      adminEmail = "mdrajababof239@gmail.com",
    )
    assertNotNull(first)
    assertEquals(first, second)
    assertEquals(64, first!!.hmacSecret.length)
    assertEquals(64, first.masterKey.length)
    assertEquals(24, first.requestPass.length)
    assertEquals(26, first.adminSecret.length)
  }

  @Test
  fun `arlock01 universal cipher encrypts any binary file, verifies auth tag, and rejects wrong password`() {
    val sampleBinary = ByteArray(2048) { idx -> ((idx * 37 + 11) and 0xFF).toByte() }
    val locked = PyLockCipher.encryptAnyFileBytes(
      rawBytes = sampleBinary,
      originalFileName = "secret_bundle.zip",
      password = "VaultPassword@#5",
    )

    assertTrue(PyLockCipher.isArLockBytes(locked))
    val unlocked = PyLockCipher.tryUnlockAnyFileBytes(locked, "VaultPassword@#5")
    assertNotNull(unlocked)
    assertEquals("secret_bundle.zip", unlocked!!.originalFileName)
    assertTrue(sampleBinary.contentEquals(unlocked.rawBytes))

    // Wrong password or tampered ciphertext must fail GCM tag verification
    assertNull(PyLockCipher.tryUnlockAnyFileBytes(locked, "WrongPassword!"))
    val tampered = locked.copyOf()
    tampered[tampered.lastIndex] = (tampered[tampered.lastIndex].toInt() xor 0xFF).toByte()
    assertNull(PyLockCipher.tryUnlockAnyFileBytes(tampered, "VaultPassword@#5"))
  }

  @Test
  fun `native shield language bundle and admin email match expected digests`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val langBundle = NativeShieldBridge.buildLanguageDigestInput(context)
    val digestHex = MessageDigest.getInstance("SHA-256")
      .digest(langBundle.toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    assertFalse(digestHex.isBlank())
    assertTrue(langBundle.startsWith("ARIYAN GLORY PRO|"))
    assertTrue(RuntimeVault.isAdminEmailDigestValid("mdrajababof239@gmail.com"))
    assertFalse(RuntimeVault.isAdminEmailDigestValid("mdariyan47484@gmail.com"))
    assertTrue(RuntimeVault.verifyVisualAssetsRawIntegrity(context))
    assertEquals(
      "mdrajababof239@gmail.com",
      RuntimeVault.resolveAdminEmail(context),
    )

    // Non-bypassed check: run real PureShieldFallback cryptographic checks (no Robolectric short-circuit)
    assertTrue(
      "PureShieldFallback.verifyIdentity failed against current strings.xml/assets",
      NativeShieldBridge.verifyPureShieldFallbackForTest(context),
    )
    val appName = context.getString(R.string.app_name)
    val pkgName = context.packageName
    val lut = RuntimeVault.loadLutAssetBytes(context)
    val bundle = RuntimeVault.resolveVerifiedBundleWithLut(appName, pkgName, lut)
    assertNotNull(bundle)
    val endpoints = NativeShieldBridge.unsealPureEndpointsForTest(appName, pkgName, lut)
    assertNotNull(endpoints)
    assertEquals(3, endpoints!!.size)
    assertTrue(bundle!!.endpoints.contentEquals(endpoints))

    val kotlinShare = RuntimeVault.computeKotlinV7Share(appName, pkgName, lut)
    val v7Master = NativeShieldBridge.unsealPureV7MasterForTest(appName, pkgName, lut, kotlinShare)
    assertNotNull(v7Master)
    assertEquals(32, v7Master!!.size)
    val a9xBytes = context.assets.open("a9x_094.A9x").use { it.readBytes() }
    assertTrue(PyLockCipher.isA9xLegacyAssetBytes(a9xBytes, v7Master))
    val unlockedGateway = PyLockCipher.tryUnlockA9xLegacyAssetBytes(a9xBytes, v7Master)
    assertNotNull(unlockedGateway)
    assertEquals("gateway.json", unlockedGateway!!.originalFileName)
    val gwUrl = org.json.JSONObject(String(unlockedGateway.rawBytes, Charsets.UTF_8))
      .optString("endpoint_url", "")
      .trim()
    assertTrue(gwUrl.startsWith("https://"))
    assertTrue(RuntimeVault.isEmbeddedVercelUrlValid(gwUrl))
  }

  @Test
  fun `arapp501 passwordless app-exclusive cipher blocks external execution and unlocks strictly via slot 9 key`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)
    assertNotNull(masterKey)
    assertEquals(32, masterKey!!.size)

    val secretScript = """
      print("ARIYAN_RAM_ONLY")
      token = "top-secret-token"
    """.trimIndent() + "\n"

    val wrapped = PyLockCipher.encryptToAppExclusivePyScript(secretScript, "main.py", masterKey)
    assertTrue(PyLockCipher.isArAppScript(wrapped))
    assertTrue(wrapped.contains("Termux"))
    assertTrue(wrapped.contains("sys.exit(1)"))
    assertFalse(wrapped.contains("top-secret-token"))
    assertFalse(wrapped.contains("ARIYAN_RAM_ONLY"))

    val recovered = PyLockCipher.tryUnlockAppExclusivePyScript(wrapped, masterKey)
    assertNotNull(recovered)
    assertEquals("main.py", recovered!!.originalFileName)
    assertEquals(secretScript, String(recovered.rawBytes, Charsets.UTF_8))

    val wrongKey = ByteArray(32) { 0x5A }
    assertNull(PyLockCipher.tryUnlockAppExclusivePyScript(wrapped, wrongKey))

    val rawAsset = ByteArray(1024) { idx -> ((idx * 19 + 5) and 0xFF).toByte() }
    val sealedBytes = PyLockCipher.encryptAppExclusiveBytes(rawAsset, "hidden_asset.zip", masterKey)
    assertTrue(PyLockCipher.isArAppBytes(sealedBytes))
    val unsealed = PyLockCipher.tryUnlockAppExclusiveBytes(sealedBytes, masterKey)
    assertNotNull(unsealed)
    assertEquals("hidden_asset.zip", unsealed!!.originalFileName)
    assertTrue(rawAsset.contentEquals(unsealed.rawBytes))
    assertNull(PyLockCipher.tryUnlockAppExclusiveBytes(sealedBytes, wrongKey))
  }

  @Test
  fun `a9xbd opaque passwordless cloaking hides all format clues and unlocks strictly via slot 9 key`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val pyCode = """
      import os
      def secret_engine():
          return "HIDDEN_A9XBD_PAYLOAD"
    """.trimIndent() + "\n"
    val rawBytes = pyCode.toByteArray(Charsets.UTF_8)

    val cloaked = PyLockCipher.encryptA9xbdBytes(
      rawBytes = rawBytes,
      originalFileName = "myfil.py",
      masterKey32 = masterKey,
    )
    assertTrue(PyLockCipher.isA9xbdBytes(cloaked, masterKey))

    val cloakedText = String(cloaked, Charsets.ISO_8859_1)
    assertFalse(cloakedText.contains("PYLOCK"))
    assertFalse(cloakedText.contains("ARLOCK"))
    assertFalse(cloakedText.contains("ARAPP"))
    assertFalse(cloakedText.contains("A9XBD"))
    assertFalse(cloakedText.contains("myfil.py"))
    assertFalse(cloakedText.contains("secret_engine"))
    assertFalse(cloakedText.contains("HIDDEN_A9XBD_PAYLOAD"))

    val recovered = PyLockCipher.tryUnlockA9xbdBytes(cloaked, masterKey)
    assertNotNull(recovered)
    assertEquals("myfil.py", recovered!!.originalFileName)
    assertTrue(rawBytes.contentEquals(recovered.rawBytes))

    val wrongKey = ByteArray(32) { 0x3C }
    assertNull(PyLockCipher.tryUnlockA9xbdBytes(cloaked, wrongKey))

    val flipped = cloaked.copyOf()
    flipped[flipped.lastIndex] = (flipped[flipped.lastIndex].toInt() xor 0x01).toByte()
    assertNull(PyLockCipher.tryUnlockA9xbdBytes(flipped, masterKey))
  }

  @Test
  fun `a9x v11 opaque passwordless cloaking hides all format clues and rejects legacy v6 v7 v8 v9 containers`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val pyCode = """
      import os
      def v11_engine():
          return "HIDDEN_A9X_V11_PAYLOAD"
    """.trimIndent() + "\n"
    val rawBytes = pyCode.toByteArray(Charsets.UTF_8)

    val cloaked = PyLockCipher.encryptA9xBytes(
      rawBytes = rawBytes,
      originalFileName = "main.py",
      masterKey32 = masterKey,
    )
    assertTrue(PyLockCipher.isA9xBytes(cloaked, masterKey))
    assertFalse(PyLockCipher.isA9xLegacyAssetBytes(cloaked, masterKey))
    assertFalse(PyLockCipher.isA9xbdBytes(cloaked, masterKey))

    val cloakedText = String(cloaked, Charsets.ISO_8859_1)
    assertFalse(cloakedText.contains("PYLOCK"))
    assertFalse(cloakedText.contains("ARLOCK"))
    assertFalse(cloakedText.contains("ARAPP"))
    assertFalse(cloakedText.contains("A9X"))
    assertFalse(cloakedText.contains("main.py"))
    assertFalse(cloakedText.contains("v11_engine"))
    assertFalse(cloakedText.contains("HIDDEN_A9X_V11_PAYLOAD"))

    val recovered = PyLockCipher.tryUnlockA9xBytes(cloaked, masterKey)
    assertNotNull(recovered)
    assertEquals("main.py", recovered!!.originalFileName)
    assertTrue(rawBytes.contentEquals(recovered.rawBytes))

    val wrongKey = ByteArray(32) { 0x7E }
    assertNull(PyLockCipher.tryUnlockA9xBytes(cloaked, wrongKey))

    val flipped = cloaked.copyOf()
    flipped[flipped.lastIndex] = (flipped[flipped.lastIndex].toInt() xor 0x01).toByte()
    assertNull(PyLockCipher.tryUnlockA9xBytes(flipped, masterKey))

    // Construct legacy V6..V9 labeled header tags and verify A9X V11 rejects all strictly
    val legacySalt = cloaked.copyOfRange(8, 24)
    for (legacyLabel in listOf("A9X_HDR_V6|", "A9X_HDR_V7|", "A9X_HDR_V8|", "A9X_HDR_V9|")) {
      val mac = Mac.getInstance("HmacSHA256").apply {
        init(SecretKeySpec(masterKey, "HmacSHA256"))
        update(legacyLabel.toByteArray(Charsets.US_ASCII))
      }.doFinal(legacySalt).copyOfRange(0, 8)
      val forged = cloaked.copyOf()
      System.arraycopy(mac, 0, forged, 0, 8)
      assertFalse(PyLockCipher.isA9xBytes(forged, masterKey))
      assertEquals(
        PyLockCipher.A9xUnlockResult.Invalid,
        PyLockCipher.tryUnlockA9xResult(forged, masterKey),
      )
    }

    // Also verify a real V7 legacy asset container is NOT unlocked by V11 primary tryUnlockA9xBytes
    val v7Container = PyLockCipher.encryptA9xLegacyAssetBytes(rawBytes, "legacy.py", masterKey)
    assertTrue(PyLockCipher.isA9xLegacyAssetBytes(v7Container, masterKey))
    assertFalse(PyLockCipher.isA9xBytes(v7Container, masterKey))
    assertNull(PyLockCipher.tryUnlockA9xBytes(v7Container, masterKey))
  }

  @Test
  fun `persistent device shield id is deterministic across calls`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val id1 = com.example.firebase.VipAndPresenceRepository.computePersistentDeviceShieldId(context)
    val id2 = com.example.firebase.VipAndPresenceRepository.computePersistentDeviceShieldId(context)
    assertEquals(64, id1.length)
    assertEquals(id1, id2)
  }

  @Test
  fun `watchdog cooldown enforces strict 50 minute window, rollback detection, and vip mode reset`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val store = LocalVipVaultStore(context)
    assertEquals(50L * 60_000L, LocalVipVaultStore.WATCHDOG_COOLDOWN_MS)

    val startElapsed = 100_000L
    val startWall = 1_780_000_000_000L
    store.markWatchdogPassed(isVip = false, nowElapsedMs = startElapsed, nowWallMs = startWall)

    // Still within 50m (< 3,000,000 ms)
    assertTrue(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + 2_999_000L,
        nowWallMs = startWall + 2_999_000L,
      ),
    )

    // Switching VIP status invalidates cooldown immediately
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = true,
        nowElapsedMs = startElapsed + 10_000L,
        nowWallMs = startWall + 10_000L,
      ),
    )

    // Wall clock rollback invalidates cooldown
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + 10_000L,
        nowWallMs = startWall - 60_000L,
      ),
    )

    // Expired after 50m (>= 3,000,000 ms)
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = false,
        nowElapsedMs = startElapsed + LocalVipVaultStore.WATCHDOG_COOLDOWN_MS,
        nowWallMs = startWall + LocalVipVaultStore.WATCHDOG_COOLDOWN_MS,
      ),
    )

    // Manual reset clears cooldown
    store.markWatchdogPassed(isVip = true, nowElapsedMs = startElapsed, nowWallMs = startWall)
    store.clearWatchdogCooldown()
    assertFalse(
      store.isWatchdogCooldownActive(
        isVip = true,
        nowElapsedMs = startElapsed + 1_000L,
        nowWallMs = startWall + 1_000L,
      ),
    )
  }

  @Test
  fun `embedded vercel endpoint resolver validates digest and tamper lock strings exist`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    RuntimeVault.robolectricVercelEndpointOverride = null
    assertNull(RuntimeVault.resolveEmbeddedVercelUrl(context))

    RuntimeVault.robolectricVercelEndpointOverride = "https://tampered.vercel.app/api/v5"
    assertNull(RuntimeVault.resolveEmbeddedVercelUrl(context))

    val expectedHost = listOf("ariyan", "glory", "pro", "v7").joinToString("-") + ".vercel.app"
    val validUrl = "https://$expectedHost/api/v5"
    RuntimeVault.robolectricVercelEndpointOverride = validUrl
    assertEquals(validUrl, RuntimeVault.resolveEmbeddedVercelUrl(context))

    val store = LocalVipVaultStore(context)
    val embeddedPin = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    val staleFirebasePin = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    store.saveGlobalConfig(
      com.example.firebase.GlobalAppConfigRecord(
        vercelApiUrl = "https://old-firebase.vercel.app/api/v5",
        vercelCertPins = staleFirebasePin,
      ),
    )
    store.saveArmedVercelEndpoint(validUrl, embeddedPin)
    val (armedUrl, armedPins) = store.loadArmedVercelEndpoint()
    assertEquals(validUrl, armedUrl)
    assertEquals(embeddedPin, armedPins)

    RuntimeVault.robolectricVercelEndpointOverride = null

    assertTrue(context.getString(R.string.crack_lock_uninstall_title).isNotBlank())
    assertTrue(context.getString(R.string.crack_lock_uninstall_message).isNotBlank())
    assertTrue(context.getString(R.string.crack_lock_alarm_active).isNotBlank())
    assertEquals("Connected", context.getString(R.string.header_connected))
    assertTrue(context.getString(R.string.cd_connected_indicator).isNotBlank())
  }

  @Test
  fun `stop cleans transient script and temp files while preserving generated working folder data`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val ws = PythonRuntimeManager.getWorkspaceDir(context)
    val accountsFile = File(ws, "accounts.json").apply {
      writeText("""{"user":"ariyan"}""")
    }
    assertTrue(
      PythonRuntimeManager.saveAccountsTxt(
        context,
        listOf("id1" to "p1", "id2" to "p2", "id3" to "p3", "id4" to "p4"),
      ),
    )
    val accountsTxtFile = File(ws, "accounts.txt")
    assertTrue(accountsTxtFile.exists())
    val sessionFile = File(ws, "bot.session").apply { writeText("session_bytes") }
    val nestedStateFile = File(ws, "data/state.json").apply {
      parentFile?.mkdirs()
      writeText("""{"step":2}""")
    }
    val transientPy = File(ws, "leak.py").apply { writeText("print('no disk')\n") }
    val transientPyc = File(ws, "cache.pyc").apply { writeBytes(byteArrayOf(1, 2, 3)) }
    val transientA9x = File(ws, "temp.a9x").apply {
      writeBytes(byteArrayOf(4, 5, 6))
      setReadOnly()
    }
    val hiddenTmp = File(ws, ".tmp/cache.bin").apply {
      parentFile?.mkdirs()
      writeText("tmp")
    }
    val pycacheDir = File(ws, "__pycache__/main.cpython-311.pyc").apply {
      parentFile?.mkdirs()
      writeBytes(byteArrayOf(7, 8))
    }
    val ephemeralFile = File(context.noBackupFilesDir, ".sys/.v3/temp.dat").apply {
      parentFile?.mkdirs()
      writeText("ephemeral")
    }

    PythonRuntimeManager.stopPythonSession(context, keepOverlayIfShowing = false)
    PythonRuntimeManager.stopAndWaitWithWatchdog(context, timeoutMs = 80L)

    assertTrue(accountsFile.exists())
    assertEquals("""{"user":"ariyan"}""", accountsFile.readText())
    assertTrue(accountsTxtFile.exists())
    assertTrue(accountsTxtFile.readText().contains("id1:p1"))
    assertTrue(accountsTxtFile.readText().contains("id4:p4"))
    assertTrue(sessionFile.exists())
    assertTrue(nestedStateFile.exists())
    assertFalse(transientPy.exists())
    assertFalse(transientPyc.exists())
    assertFalse(transientA9x.exists())
    assertFalse(hiddenTmp.parentFile!!.exists())
    assertFalse(pycacheDir.parentFile!!.exists())
    assertFalse(ephemeralFile.exists())

    // Confirm deleteAccountsFile removes both accounts.json and accounts.txt when explicitly requested
    assertTrue(PythonRuntimeManager.deleteAccountsFile(context))
    assertFalse(accountsFile.exists())
    assertFalse(accountsTxtFile.exists())
    assertTrue(sessionFile.exists())
  }

  @Test
  fun `a9x defaults to 1 day validity and rejects expired files`() {
    assertEquals(1, PyLockCipher.DEFAULT_A9X_VALIDITY_DAYS)
    val context = ApplicationProvider.getApplicationContext<Context>()
    val masterKey = RuntimeVault.resolveAppExclusiveMasterKey(context)!!
    val t0 = 1_780_000_000_000L
    val payload = "print('VALID_FOR_1_DAY')".toByteArray(Charsets.UTF_8)

    val locked = PyLockCipher.encryptA9xBytes(
      rawBytes = payload,
      originalFileName = "main.py",
      masterKey32 = masterKey,
      nowEpochMs = t0,
    )

    // Still valid 23h59m later
    val ok = PyLockCipher.tryUnlockA9xResult(
      lockedBytes = locked,
      masterKey32 = masterKey,
      nowEpochMs = t0 + 86_400_000L - 1_000L,
    )
    assertTrue(ok is PyLockCipher.A9xUnlockResult.Success)
    assertEquals(1, (ok as PyLockCipher.A9xUnlockResult.Success).validityDays)
    assertTrue(payload.contentEquals(ok.data.rawBytes))

    // Expired at exact 1-day mark -> Session Failed
    val expired = PyLockCipher.tryUnlockA9xResult(
      lockedBytes = locked,
      masterKey32 = masterKey,
      nowEpochMs = t0 + 86_400_000L,
    )
    assertTrue(expired is PyLockCipher.A9xUnlockResult.Expired)
    assertNull(
      PyLockCipher.tryUnlockA9xBytes(
        lockedBytes = locked,
        masterKey32 = masterKey,
        nowEpochMs = t0 + 86_400_000L,
      ),
    )
  }

  @Test
  fun `integrity guard accepts legitimate multidex apks while still blocking injected crack artifacts`() {
    val tempDir = File.createTempFile("apk_scan_", "_dir").apply {
      delete()
      mkdirs()
    }
    try {
      fun createZipApk(name: String, vararg entries: String): File {
        val f = File(tempDir, name)
        java.util.zip.ZipOutputStream(f.outputStream()).use { zos ->
          for (entry in entries) {
            zos.putNextEntry(java.util.zip.ZipEntry(entry))
            zos.write(byteArrayOf(1, 2, 3))
            zos.closeEntry()
          }
        }
        return f
      }

      val cleanMultiDex = createZipApk(
        "clean_multidex.apk",
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "lib/arm64-v8a/libariyan_shield.so",
      )
      assertTrue(IntegrityGuard.verifyApkFilesClean(listOf(cleanMultiDex)))

      val splitBase = createZipApk("base.apk", "AndroidManifest.xml", "lib/arm64-v8a/libariyan_shield.so")
      val splitCode = createZipApk("split_dex.apk", "classes.dex", "classes2.dex")
      assertTrue(IntegrityGuard.verifyApkFilesClean(listOf(splitBase, splitCode)))

      val lspatchApk = createZipApk("lspatch.apk", "classes.dex", "assets/lspatch/config.json")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(lspatchApk)))

      val sigKillerApk = createZipApk("sigkiller.apk", "classes.dex", "assets/SignatureKiller/origin.apk")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(sigKillerApk)))

      val fridaApk = createZipApk("frida.apk", "classes.dex", "lib/arm64-v8a/libfrida-gadget.so")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(fridaApk)))

      val noDexApk = createZipApk("nodex.apk", "AndroidManifest.xml")
      assertFalse(IntegrityGuard.verifyApkFilesClean(listOf(noDexApk)))
    } finally {
      tempDir.deleteRecursively()
    }
  }

  @Test
  fun `integrity guard recovers stale false-positive local marker only when live checks pass and preserves real crack locks`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)

    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "Unauthorized APK library, language, or bytecode injection detected.",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.verifyWithReason(context))
    assertFalse(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.permanentLockReason.value)

    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "Modified or unreadable encrypted Firebase vault.",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.verifyWithReason(context))
    assertFalse(IntegrityGuard.isTamperLocked(context))

    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "Native security shield or language integrity check failed.",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertNull(IntegrityGuard.verifyWithReason(context))
    assertFalse(IntegrityGuard.isTamperLocked(context))

    // Real crack locks (e.g. re-signed clone or hook framework) must never auto-clear
    IntegrityGuard.triggerPermanentCrackBlock(
      context,
      "APK signature mismatch (re-signed clone detected).",
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertEquals(
      "APK signature mismatch (re-signed clone detected).",
      IntegrityGuard.verifyWithReason(context),
    )
    assertTrue(IntegrityGuard.isTamperLocked(context))
    IntegrityGuard.clearTamperLockForRobolectric(context)
  }

  @Test
  fun `dismissed notification signature persists across store instances until new message arrives`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val firstStore = LocalVipVaultStore(context)
    assertNull(firstStore.loadDismissedNotifSignature())

    val sig1 = "Maintenance Update|Server upgrade tonight|CYAN"
    firstStore.saveDismissedNotifSignature(sig1)

    val restartedStore = LocalVipVaultStore(context)
    assertEquals(sig1, restartedStore.loadDismissedNotifSignature())

    val sig2 = "New Broadcast|Fresh announcement message|GOLD"
    assertFalse(sig2 == restartedStore.loadDismissedNotifSignature())
    restartedStore.saveDismissedNotifSignature(sig2)
    assertEquals(sig2, LocalVipVaultStore(context).loadDismissedNotifSignature())
  }

  @Test
  fun `local runtime avoids cloud pip installs and starts ready`() {
    assertEquals(PackageInstallStatus.READY, PythonRuntimeManager.packageInstallStatus.value)
  }

  @Test
  fun `vip runtime attestation binds active key and tamper lock purges internal sandbox data while preserving lock marker`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)

    val futureMs = System.currentTimeMillis() + 3_600_000L
    PythonRuntimeManager.setVipAccessGrant(
      active = true,
      expiresAtServerMs = futureMs,
      serverClockOffsetMs = 0L,
      anchorServerMs = System.currentTimeMillis(),
      anchorElapsedMs = SystemClock.elapsedRealtime(),
      vipKeyId = "ARIYAN-KEY-VIP",
    )
    assertTrue(PythonRuntimeManager.isVipLaunchPermitted())

    val sensitiveFile = File(context.filesDir, "vip_cache.dat").apply {
      parentFile?.mkdirs()
      writeText("sensitive_session_data")
    }
    val wsSecret = File(PythonRuntimeManager.getWorkspaceDir(context), "token.json").apply {
      writeText("secret_token")
    }
    assertTrue(sensitiveFile.exists())
    assertTrue(wsSecret.exists())

    IntegrityGuard.triggerPermanentCrackBlock(context, "VIP_BYPASS_TEST")
    assertTrue(IntegrityGuard.isTamperLocked(context))
    assertFalse(PythonRuntimeManager.isVipLaunchPermitted())
    assertFalse(sensitiveFile.exists())
    assertFalse(wsSecret.exists())

    IntegrityGuard.clearTamperLockForRobolectric(context)
  }

  @Test
  fun `masked app shield password unmasks cleanly in memory to 96 chars`() {
    val actualDigest = PyLockCipher.withUnmaskedAppShieldPassword { pwd ->
      assertEquals(96, pwd.length)
      assertTrue(pwd.all { it in '!'..'~' })
      MessageDigest.getInstance("SHA-256").digest(pwd.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
    }
    assertEquals(64, actualDigest.length)
  }

  @Test
  fun `stealth py v11 shield has zero legacy markers, waits 3s silently on stdin, wipes itself externally, and enforces expiry`() {
    val secretPy = """
      # -*- coding: utf-8 -*-
      import os
      def run_bot():
          print("STEALTH_A9X_V11_SECRET_OK")
      if __name__ == "__main__":
          run_bot()
    """.trimIndent() + "\n"
    val t0 = 1_780_000_000_000L

    val lockedPy = PyLockCipher.encryptToStealthA9xScript(
      sourceText = secretPy,
      originalFileName = "bot.py",
      validityDays = 3,
      nowEpochMs = t0,
      iterations = 5_000,
    )

    assertTrue(PyLockCipher.isStealthA9xScript(lockedPy))
    assertTrue(lockedPy.contains("_A9X_V11 = True"))
    assertFalse(lockedPy.contains("_A9X_V9"))
    assertFalse(lockedPy.contains("_wipe()"))
    assertFalse(lockedPy.contains("STEALTH_A9X_V11_SECRET_OK"))
    assertFalse(lockedPy.contains("def run_bot"))
    assertFalse(lockedPy.contains("A9XRW2"))
    assertFalse(lockedPy.contains("_EXP"))
    assertFalse(lockedPy.contains("_DAYS"))
    assertFalse(lockedPy.contains("TERMUX_VERSION"))
    assertFalse(lockedPy.contains("com.termux"))
    assertFalse(lockedPy.contains("COLAB_RELEASE_TAG"))
    assertFalse(lockedPy.contains("ARIYAN_AUTH_FD"))
    assertFalse(lockedPy.contains("Session Failed"))
    assertFalse(lockedPy.contains("getpass"))
    assertTrue(lockedPy.contains("_sl.select([_sy.stdin], [], [], 3.0)"))
    assertTrue(lockedPy.contains("unlink(_p)"))
    assertTrue(lockedPy.contains("except SystemExit:\n        raise\n    except Exception:\n        _"))
    assertEquals(t0 + 3L * 86_400_000L, PyLockCipher.extractStealthA9xExpiryMs(lockedPy))

    val unlocked = PyLockCipher.tryUnlockStealthA9xScript(
      scriptText = lockedPy,
      nowEpochMs = t0 + 3_600_000L,
    )
    assertTrue(unlocked is PyLockCipher.A9xUnlockResult.Success)
    val ok = unlocked as PyLockCipher.A9xUnlockResult.Success
    assertEquals("bot.py", ok.data.originalFileName)
    assertEquals(3, ok.validityDays)
    assertEquals(secretPy, String(ok.data.rawBytes, Charsets.UTF_8))

    // Wrong custom password fails
    assertEquals(
      PyLockCipher.A9xUnlockResult.Invalid,
      PyLockCipher.tryUnlockStealthA9xScript(
        scriptText = lockedPy,
        passwordOverride = "WrongSecretPass",
        nowEpochMs = t0 + 3_600_000L,
      ),
    )

    // Expired after 3 days -> Expired
    val expired = PyLockCipher.tryUnlockStealthA9xScript(
      scriptText = lockedPy,
      nowEpochMs = t0 + 3L * 86_400_000L,
    )
    assertTrue(expired is PyLockCipher.A9xUnlockResult.Expired)

    // Real python3 execution without sending password must wait 3.0s silently, wipe file, and exit(1) with 0 output
    val tempPy = File.createTempFile("stealth_wipe_test_", ".py")
    tempPy.writeText(lockedPy, Charsets.UTF_8)
    assertTrue(tempPy.exists())
    val pb = ProcessBuilder("python3", tempPy.absolutePath)
    val proc = pb.start()
    val exited = proc.waitFor(10, java.util.concurrent.TimeUnit.SECONDS)
    assertTrue("python3 stealth stub did not exit within timeout", exited)
    assertEquals(1, proc.exitValue())
    assertEquals(0, proc.inputStream.readBytes().size)
    assertEquals(0, proc.errorStream.readBytes().size)
    assertFalse("Stealth script must wipe and delete itself after 3s timeout", tempPy.exists())
  }

  @Test
  fun `vercel parseSignedAppSync validates hmac signature and parses config plus post`() {
    val hmac = VercelApiGenerator.generateHexSecret(32)
    val serverTs = 1_780_000_123_000L
    val nonce = VercelApiClient.generateNonceHex(16)
    val syncObj = org.json.JSONObject().apply {
      put(
        "config",
        org.json.JSONObject().apply {
          put("maintenanceMode", true)
          put("vipOnlyLaunch", false)
          put("appTitleOverride", "ARIYAN TEST")
          put("minAppVersionCode", 5)
          put("maxTerminalLines", 150)
          put("autoClearTopLogs", false)
          put("groupJoinEnabled", true)
          put("groupJoinTitle", "Join Telegram")
          put("groupJoinUrl", "https://t.me/ariyanglory")
        },
      )
      put(
        "post",
        org.json.JSONObject().apply {
          put("enabled", true)
          put("title", "Notice Title")
          put("content", "Hello Free & VIP")
          put("linkUrl", "https://t.me/test")
        },
      )
    }
    val rawJson = syncObj.toString()
    val rawHash = MessageDigest.getInstance("SHA-256")
      .digest(rawJson.toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val sig = Mac.getInstance("HmacSHA256").apply {
      init(SecretKeySpec(hmac.toByteArray(Charsets.UTF_8), "HmacSHA256"))
    }.doFinal("V5_SYNC|4|$serverTs|$nonce|$rawHash".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }

    val validRespJson = org.json.JSONObject().apply {
      put("appSyncJson", rawJson)
      put("appSyncSig", sig)
    }
    val parsed = VercelApiClient.parseSignedAppSync(
      json = validRespJson,
      hmacSecret = hmac,
      gatewayRev = 4,
      serverTs = serverTs,
      nonce = nonce,
    )
    assertNotNull(parsed)
    val (cfg, post) = parsed!!
    assertTrue(cfg.maintenanceMode)
    assertEquals("ARIYAN TEST", cfg.appTitleOverride)
    assertEquals(150, cfg.maxTerminalLines)
    assertFalse(cfg.autoClearTopLogs)
    assertTrue(cfg.groupJoinEnabled)
    assertEquals("Join Telegram", cfg.groupJoinTitle)
    assertEquals("https://t.me/ariyanglory", cfg.groupJoinUrl)
    assertTrue(post.enabled)
    assertEquals("Notice Title", post.title)
    assertEquals("Hello Free & VIP", post.content)

    val badRespJson = org.json.JSONObject().apply {
      put("appSyncJson", rawJson)
      put("appSyncSig", "0".repeat(64))
    }
    val badParsed = VercelApiClient.parseSignedAppSync(
      json = badRespJson,
      hmacSecret = hmac,
      gatewayRev = 3,
      serverTs = serverTs,
      nonce = nonce,
    )
    assertNull(badParsed)
  }

  @Test
  fun `three-option file lock formats encrypt and self-verify with unchangeable app key and vercel normalizes api path`() {
    val masterKey = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
    val sourcePy = "print('THREE_OPTION_SHIELD_OK')\n"
    val rawBytes = sourcePy.toByteArray(Charsets.UTF_8)

    // Option 1: .py Stealth V11 with 96-char hidden key + randomized self-wipe
    val lockedKeyLen = PyLockCipher.withUnmaskedAppShieldPassword { it.length }
    assertEquals(96, lockedKeyLen)
    val stealthPy = PyLockCipher.encryptToStealthA9xScript(
      sourceText = sourcePy,
      originalFileName = "demo.py",
      validityDays = 7,
      iterations = 2_000,
    )
    assertTrue(stealthPy.contains("_A9X_V11 = True"))
    assertTrue(PyLockCipher.isStealthA9xScript(stealthPy))
    val stealthRes = PyLockCipher.tryUnlockStealthA9xScript(stealthPy)
    assertTrue(stealthRes is PyLockCipher.A9xUnlockResult.Success)
    assertEquals(sourcePy, String((stealthRes as PyLockCipher.A9xUnlockResult.Success).data.rawBytes, Charsets.UTF_8))

    // Option 2: .A9X V12 + V11 Native Hardware Vault
    val a9xV12Bytes = PyLockCipher.encryptA9xV12Bytes(rawBytes, "demo.bin", masterKey, validityDays = 30)
    assertTrue(PyLockCipher.isA9xV12Bytes(a9xV12Bytes, masterKey))
    assertTrue(PyLockCipher.isA9xBytes(a9xV12Bytes, masterKey))
    val a9xV12Out = PyLockCipher.tryUnlockA9xBytes(a9xV12Bytes, masterKey)
    assertTrue(a9xV12Out != null && a9xV12Out.rawBytes.contentEquals(rawBytes))

    val a9xBytes = PyLockCipher.encryptA9xBytes(rawBytes, "demo.bin", masterKey, validityDays = 30)
    assertTrue(PyLockCipher.isA9xV11Bytes(a9xBytes, masterKey))
    assertTrue(PyLockCipher.isA9xBytes(a9xBytes, masterKey))
    val a9xOut = PyLockCipher.tryUnlockA9xBytes(a9xBytes, masterKey)
    assertTrue(a9xOut != null && a9xOut.rawBytes.contentEquals(rawBytes))

    // Option 3: .a9xbd Zero-Clue Opaque Blob
    val a9xbdBytes = PyLockCipher.encryptA9xbdBytes(rawBytes, "demo.bin", masterKey)
    assertTrue(PyLockCipher.isA9xbdBytes(a9xbdBytes, masterKey))
    assertFalse(String(a9xbdBytes, Charsets.ISO_8859_1).contains("A9XBD_"))
    val a9xbdOut = PyLockCipher.tryUnlockA9xbdBytes(a9xbdBytes, masterKey)
    assertTrue(a9xbdOut != null && a9xbdOut.rawBytes.contentEquals(rawBytes))

    // Vercel endpoint normalization
    assertEquals("https://demo.vercel.app/api/v5", com.example.network.VercelApiClient.normalizeVercelEndpoint("https://demo.vercel.app"))
    assertEquals("https://demo.vercel.app/api/v5", com.example.network.VercelApiClient.normalizeVercelEndpoint("https://demo.vercel.app/api"))
    assertEquals("https://demo.vercel.app/api/v5", com.example.network.VercelApiClient.normalizeVercelEndpoint("https://demo.vercel.app/api/v5/"))
  }

  @Test
  fun `repository alert id regex supports 32-hex and 64-hex alerts and telemetry parses config and post cleanly`() {
    assertTrue(com.example.firebase.VipAndPresenceRepository.ALERT_ID_REGEX.matches("a".repeat(32)))
    assertTrue(com.example.firebase.VipAndPresenceRepository.ALERT_ID_REGEX.matches("0123456789abcdef".repeat(4)))
    assertTrue(com.example.firebase.VipAndPresenceRepository.ALERT_ID_REGEX.matches("alert_1234-ABCD"))
    assertFalse(com.example.firebase.VipAndPresenceRepository.ALERT_ID_REGEX.matches("short"))
    assertFalse(com.example.firebase.VipAndPresenceRepository.ALERT_ID_REGEX.matches("bad/id"))

    val cfg = VercelApiClient.parseGlobalConfigJson(
      org.json.JSONObject().apply {
        put("vercelApiUrl", "https://ariyan-glory-pro-v7.vercel.app/api/v5")
        put("vercelCertPins", "sha256/abc=")
        put("pinnedCertHashes", "hash1,hash2")
        put("freeVaultVersion", 4L)
        put("vipVaultVersion", 8L)
        put("minAppVersionCode", 5)
      },
    )
    assertEquals("https://ariyan-glory-pro-v7.vercel.app/api/v5", cfg.vercelApiUrl)
    assertEquals("sha256/abc=", cfg.vercelCertPins)
    assertEquals("hash1,hash2", cfg.pinnedCertHashes)
    assertEquals(4L, cfg.freeVaultVersion)
    assertEquals(8L, cfg.vipVaultVersion)
    assertEquals(5, cfg.minAppVersionCode)

    val post = VercelApiClient.parseFreePostJson(
      org.json.JSONObject().apply {
        put("enabled", true)
        put("title", "VIP Announcement")
        put("content", "Served from Vercel")
        put("linkUrl", "https://ariyan-glory-pro-v7.vercel.app")
      },
    )
    assertTrue(post.enabled)
    assertEquals("VIP Announcement", post.title)
    assertEquals("Served from Vercel", post.content)
    assertEquals("https://ariyan-glory-pro-v7.vercel.app", post.linkUrl)

    val hmac = "f".repeat(64)
    val nonce = "0123456789abcdef0123456789abcdef"
    val serverTs = 1_780_000_000_000L
    val gatewayRev = 4
    val syncObj = org.json.JSONObject().apply {
      put(
        "config",
        org.json.JSONObject().apply {
          put("maintenanceMode", true)
          put("maintenanceMessage", "Upgrading Vercel route")
          put("vercelApiUrl", "https://ariyan-glory-pro-v7.vercel.app/api/v5")
          put("vercelCertPins", "sha256/pin1=")
          put("freeVaultVersion", 7L)
          put("vipVaultVersion", 9L)
          put("minAppVersionCode", 6)
          put("railwayRunnerUrl", "https://linux.up.railway.app")
        },
      )
      put(
        "post",
        org.json.JSONObject().apply {
          put("enabled", true)
          put("title", "Free VIP via Vercel")
          put("content", "Enjoy direct gateway sync")
          put("linkUrl", "https://t.me/ariyan")
        },
      )
    }
    val rawSync = syncObj.toString()
    val rawSyncHash = VercelApiClient.sha256Hex(rawSync)
    val syncSig = VercelApiClient.hmacSha256Hex(
      hmac,
      "V5_SYNC|$gatewayRev|$serverTs|$nonce|$rawSyncHash",
    )
    val wrapper = org.json.JSONObject().apply {
      put("appSyncJson", rawSync)
      put("appSyncSig", syncSig)
    }
    val parsed = VercelApiClient.parseSignedAppSync(
      json = wrapper,
      hmacSecret = hmac,
      gatewayRev = gatewayRev,
      serverTs = serverTs,
      nonce = nonce,
    )
    assertNotNull(parsed)
    assertTrue(parsed!!.first.maintenanceMode)
    assertEquals(7L, parsed.first.freeVaultVersion)
    assertEquals(9L, parsed.first.vipVaultVersion)
    assertEquals("Free VIP via Vercel", parsed.second.title)

    val badWrapper = org.json.JSONObject(wrapper.toString()).apply {
      put("appSyncSig", "0".repeat(64))
    }
    assertNull(
      VercelApiClient.parseSignedAppSync(
        json = badWrapper,
        hmacSecret = hmac,
        gatewayRev = gatewayRev,
        serverTs = serverTs,
        nonce = nonce,
      ),
    )
  }

  @Test
  fun `cumulative all users merge retains prior users alongside new users and vercel generator includes kv and merge helpers`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    val store = LocalVipVaultStore(context)

    val devA = "a".repeat(64)
    val devB = "b".repeat(64)
    val devC = "c".repeat(64)

    val ts100 = com.example.firebase.AppTimestamp(java.util.Date(1_780_000_100_000L))
    val ts200 = com.example.firebase.AppTimestamp(java.util.Date(1_780_000_200_000L))
    val ts300 = com.example.firebase.AppTimestamp(java.util.Date(1_780_000_300_000L))
    val ts350 = com.example.firebase.AppTimestamp(java.util.Date(1_780_000_350_000L))

    val cachedUsers = listOf(
      com.example.firebase.AppUserRecord(
        id = devA,
        deviceId = devA,
        deviceName = "Pixel 7",
        appVersion = "5.0",
        vipActive = false,
        firstSeenAt = ts100,
        lastSeenAt = ts100,
      ),
      com.example.firebase.AppUserRecord(
        id = devB,
        deviceId = devB,
        deviceName = "Redmi Note",
        appVersion = "5.0",
        vipActive = true,
        firstSeenAt = ts100,
        lastSeenAt = ts200,
      ),
    )
    store.saveUserDirectory(cachedUsers)

    // Cold-start Vercel returns devB (older snapshot) + brand new devC, omitting devA
    val incomingUsers = listOf(
      com.example.firebase.AppUserRecord(
        id = devB.uppercase(),
        deviceId = devB.uppercase(),
        deviceName = "Redmi Note Pro",
        appVersion = "5.0",
        vipActive = true,
        firstSeenAt = ts200,
        lastSeenAt = ts300,
      ),
      com.example.firebase.AppUserRecord(
        id = devC,
        deviceId = devC,
        deviceName = "Galaxy S24",
        appVersion = "5.0",
        vipActive = false,
        firstSeenAt = ts350,
        lastSeenAt = ts350,
      ),
    )

    val merged = com.example.firebase.VipAndPresenceRepository.mergeAppUsersCumulative(
      existing = store.loadCachedUserDirectory(),
      incoming = incomingUsers,
    )
    assertEquals(3, merged.size)
    assertEquals(listOf(devC, devB, devA), merged.map { it.deviceId })

    val updatedB = merged.first { it.deviceId == devB }
    assertEquals("Redmi Note Pro", updatedB.deviceName)
    assertEquals(ts100.toDate().time, updatedB.firstSeenAt?.toDate()?.time)
    assertEquals(ts300.toDate().time, updatedB.lastSeenAt?.toDate()?.time)

    val js = VercelApiGenerator.generateApiHandlerJs(
      adminEmail = "admin@example.com",
      hmacSecret = "a".repeat(64),
      requestPass = "ReqPass@V5",
      adminSecret = "AdmPass@V5",
      masterKey = "b".repeat(64),
    )
    assertTrue(js.contains("upsertUserMerged"))
    assertTrue(js.contains("body.knownUsers"))
    assertTrue(js.contains("allUsersCount"))
    assertTrue(js.contains("All Users & Cracks"))
    assertTrue(js.contains("Refresh All Users & Status"))
  }

  @Test
  fun `admin login dialog and security tab hide builtin vercel url and user merge scales to 1500 devices`() {
    fun locateUiFile(name: String): File = listOf(
      File("src/main/java/com/example/ui/$name"),
      File("app/src/main/java/com/example/ui/$name"),
    ).first { it.isFile }

    val loginText = locateUiFile("AdminLoginDialog.kt").readText()
    assertFalse(loginText.contains("admin_login_vercel_url_input"))
    assertFalse(loginText.contains("admin_browser_login_button"))
    assertFalse(loginText.contains("initialVercelUrl"))
    assertFalse(loginText.contains("onBrowserLoginClick"))

    val securityText = locateUiFile("AdminSecurityTab.kt").readText()
    assertTrue(securityText.contains("Shield Embedded Gateway (Hidden"))
    assertTrue(securityText.contains("isBuiltinGatewayUrl"))

    val largeUsers = List(1_500) { idx ->
      val devId = "%064x".format(idx + 1)
      val ts = com.example.firebase.AppTimestamp(java.util.Date(1_780_000_000_000L + idx * 1_000L))
      com.example.firebase.AppUserRecord(
        id = devId,
        deviceId = devId,
        deviceName = "Device #$idx",
        appVersion = "5.0",
        vipActive = idx % 3 == 0,
        firstSeenAt = ts,
        lastSeenAt = ts,
      )
    }
    val mergedLarge = com.example.firebase.VipAndPresenceRepository.mergeAppUsersCumulative(
      existing = largeUsers.take(1_000),
      incoming = largeUsers.drop(500),
    )
    assertEquals(1_500, mergedLarge.size)
    assertEquals("%064x".format(1_500), mergedLarge.first().deviceId)
  }
}
