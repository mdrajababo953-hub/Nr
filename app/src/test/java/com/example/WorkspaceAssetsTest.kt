package com.example

import com.example.python.PyLockCipher
import com.example.python.RuntimeVault
import com.example.python.TerminalBuffer
import java.io.File
import java.security.MessageDigest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class WorkspaceAssetsTest {

  @Test
  fun `no static python files are bundled in apk assets`() {
    val candidates = listOf(
      File("src/main/assets/python_files"),
      File("app/src/main/assets/python_files"),
    )
    candidates.forEach { dir ->
      assertFalse(
        "Static python_files folder must not be bundled in APK assets: ${dir.absolutePath}",
        dir.exists(),
      )
    }
  }

  private fun loadShroudedLut(): ByteArray {
    listOf(
      File("src/main/assets/cyber_lut.dat"),
      File("app/src/main/assets/cyber_lut.dat"),
    ).forEach { legacy ->
      assertFalse("Legacy cyber_lut.dat must be removed: ${legacy.absolutePath}", legacy.exists())
    }
    val candidates = listOf(
      File("src/main/assets/glsl_cache.bin"),
      File("app/src/main/assets/glsl_cache.bin"),
    )
    val lutFile = candidates.firstOrNull { it.exists() }
      ?: error("Missing glsl_cache.bin asset")
    val shrouded = lutFile.readBytes()
    assertEquals(4096, shrouded.size)
    val unshrouded = RuntimeVault.unshroudLutBytes(shrouded)
    assertFalse("glsl_cache.bin must remain XOR-shrouded on disk", shrouded.contentEquals(unshrouded))
    return unshrouded
  }

  @Test
  fun `runtime vault resolves valid https sync endpoints and sealed layer blobs`() {
    val lut = loadShroudedLut()
    assertEquals(4096, lut.size)

    val bundle = RuntimeVault.resolveVerifiedBundleWithLut(
      appName = "ARIYAN GLORY PRO",
      packageName = "com.aistudio.pyrunner.kxqzmp",
      lut = lut,
    )
    assertNotNull(bundle)
    assertEquals(3, bundle!!.endpoints.size)
    bundle.endpoints.forEach { url ->
      assertTrue("Endpoint must be HTTPS: $url", url.startsWith("https://"))
    }

    val md = MessageDigest.getInstance("SHA-256")
    val sealedNameHash = md.digest(bundle.sealedName)
      .joinToString("") { "%02x".format(it) }
    val sealedVipNameHash = md.digest(bundle.sealedVipName)
      .joinToString("") { "%02x".format(it) }

    assertEquals("e03c1c52a8dc79f41e8fbf11b20a55a04c2f97a8a9271d845a1ba649536421f1", sealedNameHash)
    assertEquals("ecd1ab40b47d3b6edb1d8a5c8eb43ca1298b052f46415757332bbd1693973fdf", sealedVipNameHash)
  }

  @Test
  fun `embedded chaquopy engine provides in-memory ram execution, v11 unlock, and bundled fonts`() {
    val engineFile = listOf(
      File("src/main/python/a9x_local_engine.py"),
      File("app/src/main/python/a9x_local_engine.py"),
    ).firstOrNull { it.isFile } ?: error("Missing src/main/python/a9x_local_engine.py")
    val enginePy = engineFile.readText()
    assertFalse(enginePy.contains("_EXPECTED_ARCHIVE_SECRET_HASH"))
    assertFalse(enginePy.contains("_EXPECTED_VIP_ARCHIVE_SECRET_HASH"))
    assertFalse(enginePy.contains("9e3ca64ecaacf644e3adb7679455cb60007505219a362960286a7a62bae2b8fc"))
    assertFalse(enginePy.contains("f4efe3c4988a232f09b6a174acfda41b18c9ed8b1462c7e35fe495363311870c"))
    assertTrue(enginePy.contains("A9X_HDR_V11|"))
    assertTrue(enginePy.contains("_unlock_a9x_v11"))
    assertTrue(enginePy.contains("_unlock_stealth_py_v11"))
    assertTrue(enginePy.contains("_load_pkg_manifest"))
    assertTrue(enginePy.contains("_A9xRamModuleFinder"))
    assertTrue(enginePy.contains("def execute_in_memory("))
    assertTrue(enginePy.contains("def feed_input("))
    assertTrue(enginePy.contains("def request_stop("))

    val monoRegular = listOf(
      File("src/main/res/font/dejavu_sans_mono.ttf"),
      File("app/src/main/res/font/dejavu_sans_mono.ttf"),
    ).any { it.isFile && it.length() > 100_000L }
    val monoBold = listOf(
      File("src/main/res/font/dejavu_sans_mono_bold.ttf"),
      File("app/src/main/res/font/dejavu_sans_mono_bold.ttf"),
    ).any { it.isFile && it.length() > 100_000L }
    assertTrue("dejavu_sans_mono.ttf font resource must exist", monoRegular)
    assertTrue("dejavu_sans_mono_bold.ttf font resource must exist", monoBold)
  }

  @Test
  fun `kotlin sources contain no hardcoded vercel domain, railway urls, admin email, or leaked error text`() {
    val srcDir = listOf(File("src/main/java"), File("app/src/main/java")).firstOrNull { it.exists() }
      ?: error("Missing src/main/java")
    val kotlinFiles = srcDir.walkTopDown().filter { it.isFile && (it.extension == "kt" || it.extension == "java") }.toList()
    assertTrue(kotlinFiles.isNotEmpty())
    kotlinFiles.forEach { file ->
      val text = file.readText()
      assertFalse("Plaintext Vercel endpoint must never exist in DEX/Kotlin: ${file.path}", text.contains("ariyan-glory-pro-v5.vercel.app") || text.contains("ariyan-glory-pro-v7.vercel.app"))
      assertFalse("Plaintext Railway login/tokens URL must not exist in DEX/Kotlin: ${file.path}", text.contains("railway.com/login") || text.contains("railway.com/account/tokens"))
      assertFalse("Plaintext Railway GraphQL URL must not exist in DEX/Kotlin: ${file.path}", text.contains("backboard.railway.app"))
      assertFalse("Admin email must not exist in DEX/Kotlin: ${file.path}", text.contains("mdariyan47484"))
      assertFalse("Old admin email must not remain: ${file.path}", text.contains("mdrajababof239"))
      assertFalse("Legacy admin email must not remain: ${file.path}", text.contains("mdariyan6767676"))
      assertFalse("User-facing Vercel check error must not exist: ${file.path}", text.contains("Stopped (Vercel check failed)"))
      assertFalse("Legacy cyber_lut.dat reference must not remain: ${file.path}", text.contains("cyber_lut.dat"))
    }
  }

  @Test
  fun `manifest declares vibrate permission, gradle enables resource optimization plus r8 full mode, and native anti-dump is wired`() {
    val manifest = listOf(File("src/main/AndroidManifest.xml"), File("app/src/main/AndroidManifest.xml")).firstOrNull { it.exists() }
      ?: error("Missing AndroidManifest.xml")
    assertTrue(manifest.readText().contains("android.permission.VIBRATE"))

    val gradleProps = listOf(File("../gradle.properties"), File("gradle.properties")).firstOrNull { it.exists() }
      ?: error("Missing gradle.properties")
    val propsText = gradleProps.readText()
    assertTrue(propsText.contains("android.enableResourceOptimizations=true"))
    assertTrue(propsText.contains("android.enableR8.fullMode=true"))

    val proguardRules = listOf(File("proguard-rules.pro"), File("app/proguard-rules.pro")).firstOrNull { it.exists() }
      ?: error("Missing proguard-rules.pro")
    val rulesText = proguardRules.readText()
    assertTrue(rulesText.contains("-obfuscationdictionary proguard-dict.txt"))
    assertTrue(rulesText.contains("-overloadaggressively"))

    val proguardDict = listOf(File("proguard-dict.txt"), File("app/proguard-dict.txt")).firstOrNull { it.exists() }
      ?: error("Missing proguard-dict.txt")
    assertTrue(proguardDict.readLines().filter { it.isNotBlank() }.size >= 200)

    val nativeCpp = listOf(File("src/main/cpp/ariyan_shield.cpp"), File("app/src/main/cpp/ariyan_shield.cpp")).firstOrNull { it.exists() }
      ?: error("Missing ariyan_shield.cpp")
    assertTrue(nativeCpp.readText().contains("PR_SET_DUMPABLE"))

    val tempDir = File.createTempFile("apk_mod_scan_", "_dir").apply {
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
      assertTrue(com.example.python.IntegrityGuard.verifyApkFilesClean(listOf(createZipApk("clean.apk", "classes.dex", "lib/arm64-v8a/libariyan_shield.so"))))
      assertFalse(com.example.python.IntegrityGuard.verifyApkFilesClean(listOf(createZipApk("mt.apk", "classes.dex", "assets/mtmanager_hook.bin"))))
      assertFalse(com.example.python.IntegrityGuard.verifyApkFilesClean(listOf(createZipApk("np.apk", "classes.dex", "lib/arm64-v8a/libnpmanager.so"))))
      assertFalse(com.example.python.IntegrityGuard.verifyApkFilesClean(listOf(createZipApk("bak.apk", "classes.dex", "classes.dex.bak"))))
    } finally {
      tempDir.deleteRecursively()
    }
  }

  @Test
  fun `runtime vault rejects tampered app name, package name, or lut`() {
    val lut = loadShroudedLut()
    assertNull(
      RuntimeVault.resolveVerifiedBundleWithLut(
        appName = "PyRunner",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = lut,
      ),
    )
    assertNull(
      RuntimeVault.resolveVerifiedBundleWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.fake.package",
        lut = lut,
      ),
    )
    val badLut = lut.copyOf()
    badLut[0] = (badLut[0].toInt() xor 0xFF).toByte()
    assertNull(
      RuntimeVault.resolveVerifiedBundleWithLut(
        appName = "ARIYAN GLORY PRO",
        packageName = "com.aistudio.pyrunner.kxqzmp",
        lut = badLut,
      ),
    )
  }

  @Test
  fun `terminal buffer defaults to 120 lines with auto-clear and handles coalesced appends`() {
    val buf = TerminalBuffer(maxLines = 120)
    val sb = StringBuilder()
    for (i in 1..600) {
      sb.append("line-$i\n")
    }
    assertTrue(buf.appendChunkOnly(sb.toString()))
    val snap = buf.snapshot()
    assertEquals(120, snap.size)
    assertEquals("line-481", snap.first().rawText)
    assertEquals("line-600", snap.last().rawText)

    val huge = "A".repeat(4000) + "\n"
    assertTrue(buf.appendChunkOnly(huge))
    val hugeSnap = buf.snapshot()
    assertEquals(120, hugeSnap.size)
    assertEquals(1600, hugeSnap.last().rawText.length)
  }

  @Test
  fun `a9x decoy swarm has 261 uniform opaque files and res values contain zero plaintext firebase credentials`() {
    val assetsDir = listOf(
      File("src/main/assets"),
      File("app/src/main/assets"),
    ).firstOrNull { it.isDirectory } ?: error("Missing assets dir")
    val a9xFiles = assetsDir.listFiles()?.filter { it.isFile && it.name.endsWith(".A9x") }.orEmpty()
    assertTrue("Expected >= 250 decoy A9x files, got ${a9xFiles.size}", a9xFiles.size >= 250)
    a9xFiles.forEach { f ->
      val bytes = f.readBytes()
      assertEquals("Uniform byte length required for decoy ${f.name}", 512, bytes.size)
      val iso = String(bytes, Charsets.ISO_8859_1)
      assertFalse(iso.contains("gen-lang-client"))
      assertFalse(iso.contains("AIzaSy"))
      assertFalse(iso.contains("firebase"))
      assertFalse(iso.contains("personal.json"))
      assertFalse(iso.contains("1040643683716"))
      assertFalse(iso.contains("309765120616"))
    }

    val valuesDir = listOf(File("src/main/res/values"), File("app/src/main/res/values"))
      .firstOrNull { it.exists() } ?: error("Missing res/values")
    valuesDir.walkTopDown().filter { it.isFile && it.extension == "xml" }.forEach { xml ->
      val text = xml.readText()
      assertFalse("Plaintext Firebase project leaked in ${xml.name}", text.contains("gen-lang-client"))
      assertFalse("Plaintext Firebase DB ID leaked in ${xml.name}", text.contains("ai-studio-android-a9xbdais"))
      assertFalse("Plaintext Firebase DB ID leaked in ${xml.name}", text.contains("ai-studio-android-ariyangl"))
      assertFalse("Plaintext Firebase API key leaked in ${xml.name}", text.contains("AIzaSy"))
      assertFalse("Plaintext Google Web Client ID leaked in ${xml.name}", text.contains("apps.googleusercontent.com"))
    }
  }

  @Test
  fun `vercel gateway url is absent from K_VC arrays and sealed inside 512-byte V7 a9x binary`() {
    val bridgeFile = listOf(
      File("src/main/java/com/example/security/NativeShieldBridge.kt"),
      File("app/src/main/java/com/example/security/NativeShieldBridge.kt"),
    ).firstOrNull { it.exists() } ?: error("Missing NativeShieldBridge.kt")
    val cppFile = listOf(
      File("src/main/cpp/ariyan_shield.cpp"),
      File("app/src/main/cpp/ariyan_shield.cpp"),
    ).firstOrNull { it.exists() } ?: error("Missing ariyan_shield.cpp")

    assertFalse(bridgeFile.readText().contains("K_VC"))
    assertFalse(bridgeFile.readText().contains("K_HASH_VC"))
    assertFalse(cppFile.readText().contains("K_VC"))
    assertFalse(cppFile.readText().contains("K_HASH_VC"))

    val lut = loadShroudedLut()
    val seed = ByteArray(32)
    val lutSeed = byteArrayOf(
      0x39.toByte(), 0x89.toByte(), 0x43.toByte(), 0x16.toByte(), 0xB2.toByte(), 0xCD.toByte(), 0x69.toByte(), 0xF9.toByte(),
      0xB1.toByte(), 0xB3.toByte(), 0x72.toByte(), 0x7A.toByte(), 0xBB.toByte(), 0x78.toByte(), 0x66.toByte(), 0x03.toByte(),
      0xE2.toByte(), 0x96.toByte(), 0x8A.toByte(), 0x14.toByte(), 0x92.toByte(), 0x2C.toByte(), 0x0D.toByte(), 0xCE.toByte(),
      0x6F.toByte(), 0x60.toByte(), 0xA6.toByte(), 0x9D.toByte(), 0x31.toByte(), 0x34.toByte(), 0x14.toByte(), 0x55.toByte(),
    )
    for (i in 0 until 32) {
      val l0 = lut[(i * 97 + 13) and 0xFFF].toInt() and 0xFF
      val l1 = lut[(i * 211 + 59) and 0xFFF].toInt() and 0xFF
      val rot = ((l0 shl 5) or (l0 ushr 3)) and 0xFF
      seed[i] = (rot xor l1 xor (lutSeed[i].toInt() and 0xFF)).toByte()
    }
    val mdShare = MessageDigest.getInstance("SHA-256").apply {
      update(lutSeed)
      update("ARIYAN GLORY PRO".toByteArray(Charsets.UTF_8))
      update("com.aistudio.pyrunner.kxqzmp".toByteArray(Charsets.UTF_8))
      update(seed)
    }.digest()
    val v7mk = com.example.security.NativeShieldBridge.unsealNativeV7Master(
      "ARIYAN GLORY PRO",
      "com.aistudio.pyrunner.kxqzmp",
      lut,
      mdShare,
    ) ?: run {
      val fallbackCls = com.example.security.NativeShieldBridge::class.java.declaredClasses
        .first { it.simpleName == "PureShieldFallback" }
      val inst = fallbackCls.getDeclaredField("INSTANCE").apply { isAccessible = true }.get(null)
      val m = fallbackCls.getDeclaredMethod(
        "unsealV7Master",
        String::class.java,
        String::class.java,
        ByteArray::class.java,
        ByteArray::class.java,
      ).apply { isAccessible = true }
      m.invoke(inst, "ARIYAN GLORY PRO", "com.aistudio.pyrunner.kxqzmp", lut, mdShare) as? ByteArray
    }
    assertNotNull("Failed to derive V7 master key", v7mk)

    val gatewayA9x = listOf(
      File("src/main/assets/a9x_094.A9x"),
      File("app/src/main/assets/a9x_094.A9x"),
    ).firstOrNull { it.exists() } ?: error("Missing a9x_094.A9x")
    val bytes = gatewayA9x.readBytes()
    assertEquals(512, bytes.size)
    assertTrue(PyLockCipher.isA9xLegacyAssetBytes(bytes, v7mk!!))
    val unlocked = PyLockCipher.tryUnlockA9xLegacyAssetBytes(bytes, v7mk)
    assertNotNull("a9x_094.A9x failed V7 legacy asset decryption", unlocked)
    assertEquals("gateway.json", unlocked!!.originalFileName)
    val jsonText = String(unlocked.rawBytes, Charsets.UTF_8)
    val url = Regex(""""endpoint_url"\s*:\s*"([^"]+)"""").find(jsonText)?.groupValues?.getOrNull(1).orEmpty()
    assertTrue("Extracted endpoint URL digest mismatch: $url", RuntimeVault.isEmbeddedVercelUrlValid(url))
  }

  @Test
  fun `update checker matches ARIYAN_11_txt digests and release github action workflow is configured`() {
    val runtimeMgrFile = listOf(
      File("src/main/java/com/example/python/PythonRuntimeManager.kt"),
      File("app/src/main/java/com/example/python/PythonRuntimeManager.kt"),
    ).firstOrNull { it.exists() } ?: error("Missing PythonRuntimeManager.kt")
    val mgrText = runtimeMgrFile.readText()
    val expectedTagHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_11".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val expectedTxtHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_11.txt".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val oldV10TagHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_v10".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val oldV10TxtHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_v10.txt".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val oldV8TagHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_v8".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    val oldV8TxtHex = MessageDigest.getInstance("SHA-256")
      .digest("ariyan_v8.txt".toByteArray(Charsets.UTF_8))
      .joinToString("") { "%02x".format(it) }
    assertTrue("Missing ariyan_11 tag digest in PythonRuntimeManager", mgrText.contains(expectedTagHex))
    assertTrue("Missing ariyan_11.txt digest in PythonRuntimeManager", mgrText.contains(expectedTxtHex))
    assertFalse("Old ariyan_v10 digest must be removed", mgrText.contains(oldV10TagHex))
    assertFalse("Old ariyan_v10.txt digest must be removed", mgrText.contains(oldV10TxtHex))
    assertFalse("Old ariyan_v8 digest must be removed", mgrText.contains(oldV8TagHex))
    assertFalse("Old ariyan_v8.txt digest must be removed", mgrText.contains(oldV8TxtHex))
    assertFalse("Old ariyan_v7 digest must be removed", mgrText.contains("9d8a5090b26ec6cdf085173fa4670fb93af90815806cd3bddc31717ab1fb924f"))
    assertFalse("Old ariyan_v7.txt digest must be removed", mgrText.contains("4020934642ea4beaedb380d043bf31194ee173ee691d6aed8c6cef2f11dbb511"))

    val workflowFile = listOf(
      File(".github/workflows/release.yml"),
      File("../.github/workflows/release.yml"),
    ).firstOrNull { it.exists() } ?: error("Missing .github/workflows/release.yml")
    val wf = workflowFile.readText()
    assertTrue("Workflow must trigger on push", wf.contains("push:"))
    assertTrue("Workflow must install NDK 28.2.13676358", wf.contains("ndk;28.2.13676358"))
    assertTrue("Workflow must build release APK", wf.contains(":app:assembleRelease"))
    assertTrue("Workflow must verify app-release.apk", wf.contains("app/build/outputs/apk/release/app-release.apk"))
    assertTrue("Workflow must upload artifact", wf.contains("actions/upload-artifact@v4"))
  }
}
