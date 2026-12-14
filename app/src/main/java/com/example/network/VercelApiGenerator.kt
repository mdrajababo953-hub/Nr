package com.example.network

import java.security.SecureRandom

object VercelApiGenerator {

  private val secureRandom = SecureRandom()
  private const val PASS_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789@#%*"

  fun generateHexSecret(byteLength: Int = 32): String {
    val bytes = ByteArray(byteLength.coerceIn(16, 64))
    secureRandom.nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
  }

  fun generateStrongPasscode(length: Int = 24): String {
    val n = length.coerceIn(12, 48)
    val sb = StringBuilder(n)
    repeat(n) {
      sb.append(PASS_ALPHABET[secureRandom.nextInt(PASS_ALPHABET.length)])
    }
    return sb.toString()
  }

  fun generateVercelJson(): String {
    return """
      |{
      |  "version": 2,
      |  "functions": {
      |    "api/v5.js": {
      |      "maxDuration": 10,
      |      "memory": 256
      |    }
      |  },
      |  "rewrites": [
      |    { "source": "/", "destination": "/api/v5" }
      |  ],
      |  "headers": [
      |    {
      |      "source": "/api/(.*)",
      |      "headers": [
      |        { "key": "Cache-Control", "value": "no-store, no-cache, must-revalidate" },
      |        { "key": "X-Content-Type-Options", "value": "nosniff" },
      |        { "key": "X-Frame-Options", "value": "DENY" }
      |      ]
      |    }
      |  ]
      |}
    """.trimMargin() + "\n"
  }

  fun generateEnvChecklist(
    hmacSecret: String,
    requestPass: String,
    adminSecret: String,
    masterKey: String,
    adminEmail: String = "",
  ): String {
    return """
      |# Vercel -> Project Settings -> Environment Variables (Production + Preview)
      |ARIYAN_HMAC_SECRET=${hmacSecret.ifBlank { "<paste-64-hex-hmac-secret>" }}
      |ARIYAN_REQUEST_PASS=${requestPass.ifBlank { "<paste-app-request-password>" }}
      |ARIYAN_ADMIN_SECRET=${adminSecret.ifBlank { "<paste-admin-secret>" }}
      |ARIYAN_VAULT_MASTER_KEY=${masterKey.ifBlank { "<paste-64-hex-master-key-NEVER-IN-APP>" }}
      |ARIYAN_ADMIN_EMAIL=${adminEmail.ifBlank { "<admin-email>" }}
      |# Optional (Recommended for durable multi-instance persistence in Vercel):
      |# KV_REST_API_URL=<upstash-or-vercel-kv-rest-url>
      |# KV_REST_API_TOKEN=<upstash-or-vercel-kv-rest-token>
      |# Optional APK signing SHA-256 allowlist (comma-separated lowercase 64-hex):
      |# ARIYAN_ALLOWED_CERT_SHA256=
    """.trimMargin() + "\n"
  }

  private fun xorHexEncode(plain: String, maskBytes: ByteArray): String {
    val src = plain.trim().toByteArray(Charsets.UTF_8)
    if (src.isEmpty() || maskBytes.isEmpty()) return ""
    val out = ByteArray(src.size)
    for (i in src.indices) {
      out[i] = (src[i].toInt() xor maskBytes[i % maskBytes.size].toInt()).toByte()
    }
    return out.joinToString("") { "%02x".format(it) }
  }

  fun generateApiHandlerJs(
    adminEmail: String = "",
    hmacSecret: String = "",
    requestPass: String = "",
    adminSecret: String = "",
    masterKey: String = "",
    allowedCertSha256: String = "",
  ): String {
    val maskBytes = ByteArray(16).also { secureRandom.nextBytes(it) }
    val maskHex = maskBytes.joinToString("") { "%02x".format(it) }
    val encEmail = xorHexEncode(adminEmail.lowercase(), maskBytes)
    val encHmac = xorHexEncode(hmacSecret, maskBytes)
    val encReqPass = xorHexEncode(requestPass, maskBytes)
    val encAdmin = xorHexEncode(adminSecret, maskBytes)
    val encMaster = xorHexEncode(masterKey, maskBytes)
    val encCerts = xorHexEncode(allowedCertSha256.lowercase(), maskBytes)

    return """
      |// ARIYAN GLORY PRO V5 — Pure-Vercel Serverless Gateway & Full Web Admin Panel (api/v5.js)
      |// Zero external npm dependencies (Node 18+ / 20+ native crypto, fs, & fetch).
      |// Place this file at `api/v5.js` in your Vercel project alongside `vercel.json`.
      |// Optional durable persistence: link Vercel KV / Upstash Redis (KV_REST_API_URL + KV_REST_API_TOKEN).
      |
      |const crypto = require('node:crypto');
      |const fs = require('node:fs');
      |const path = require('node:path');
      |
      |const MIN_VERSION_CODE = 5;
      |const GATEWAY_REV = 5;
      |const MAX_CLOCK_SKEW_MS = 90_000;
      |const SESSION_TTL_MS = 30 * 24 * 3600_000;
      |const TMP_STORE_PATH = path.join('/tmp', 'ariyan_v5_state.json');
      |const KV_STATE_KEY = 'v5:store:state';
      |const KV_USERS_KEY = 'v5:users:all';
      |const DEFAULT_ADMIN_PASS_SALT = 'f6fbcdb14f1d77eac4b1a86bbf7d6788';
      |const DEFAULT_ADMIN_PASS_HASH = '1317334717938473a5e0bfc33f6aef9435be7dd7461c777ca330532ed90e78f2';
      |const EMBEDDED_MASK_HEX = "$maskHex";
      |const EMBEDDED_SECRETS = {
      |  email: "$encEmail",
      |  hmac: "$encHmac",
      |  req: "$encReqPass",
      |  admin: "$encAdmin",
      |  master: "$encMaster",
      |  certs: "$encCerts",
      |};
      |
      |function decodeEmbeddedField(hexVal) {
      |  if (!hexVal) return '';
      |  try {
      |    const buf = Buffer.from(String(hexVal), 'hex');
      |    const mask = Buffer.from(EMBEDDED_MASK_HEX, 'hex');
      |    if (buf.length === 0 || mask.length === 0) return '';
      |    const out = Buffer.alloc(buf.length);
      |    for (let i = 0; i < buf.length; i++) {
      |      out[i] = buf[i] ^ mask[i % mask.length];
      |    }
      |    return out.toString('utf8').trim();
      |  } catch {
      |    return '';
      |  }
      |}
      |
      |function resolveRuntimeConfig() {
      |  const envHmac = (process.env.ARIYAN_HMAC_SECRET || '').trim();
      |  const envReq = (process.env.ARIYAN_REQUEST_PASS || '').trim();
      |  const envAdmin = (process.env.ARIYAN_ADMIN_SECRET || '').trim();
      |  const envMaster = (process.env.ARIYAN_VAULT_MASTER_KEY || '').trim();
      |  const envEmail = (process.env.ARIYAN_ADMIN_EMAIL || '').trim().toLowerCase();
      |  const envCerts = (process.env.ARIYAN_ALLOWED_CERT_SHA256 || '').trim();
      |
      |  const hmacSecret = envHmac || decodeEmbeddedField(EMBEDDED_SECRETS.hmac);
      |  const requestPass = envReq || decodeEmbeddedField(EMBEDDED_SECRETS.req);
      |  const adminSecret = envAdmin || decodeEmbeddedField(EMBEDDED_SECRETS.admin);
      |  const masterKey = envMaster || decodeEmbeddedField(EMBEDDED_SECRETS.master);
      |  const adminEmail = envEmail || decodeEmbeddedField(EMBEDDED_SECRETS.email).toLowerCase();
      |  const allowedCertsRaw = envCerts || decodeEmbeddedField(EMBEDDED_SECRETS.certs);
      |
      |  const usingEnv = Boolean(envHmac && envReq && envAdmin && envMaster);
      |  const usingEmbedded = Boolean(!usingEnv && hmacSecret && requestPass && adminSecret && masterKey);
      |  return {
      |    adminEmail,
      |    hmacSecret,
      |    requestPass,
      |    adminSecret,
      |    masterKey,
      |    allowedCertsRaw,
      |    configSource: usingEnv ? 'vercel_env' : (usingEmbedded ? 'embedded_auto' : 'incomplete'),
      |  };
      |}
      |
      |// Warm-instance registries & unified persistent store (KV REST + /tmp + RAM)
      |const usedNonces = new Map();
      |const deviceRegistry = new Map();
      |const crackRegistry = [];
      |const blockedRegistry = new Map();
      |const lockoutRegistry = new Map();
      |const adminFailTracker = new Map();
      |
      |let memStore = {
      |  version: 5,
      |  updatedAt: 0,
      |  vipKeys: {},
      |  users: {},
      |  blockedDevices: {},
      |  lockouts: {},
      |  tamperAlerts: {},
      |  tamperDismissed: [],
      |  globalConfig: { minAppVersionCode: 5 },
      |  freePost: { enabled: false, title: 'vip key free', content: '', linkUrl: '' },
      |  vault: { sealedVaultBlob: '', vaultVersion: 0, freeVaultVersion: 0, vipVaultVersion: 0 },
      |  adminAuth: { adminEmail: '', passwordHash: '', passwordSalt: '', passwordVersion: 1, updatedAt: 0 },
      |};
      |let storeLoadedAt = 0;
      |
      |function defaultGlobalConfig() {
      |  return {
      |    vercelApiUrl: '',
      |    vercelCertPins: '',
      |    freeVaultVersion: 0,
      |    vipVaultVersion: 0,
      |    maintenanceMode: false,
      |    maintenanceMessage: '',
      |    vipOnlyLaunch: false,
      |    terminalInputLocked: false,
      |    blockNewRedemptions: false,
      |    allowDismissUpdate: true,
      |    forceUpdateTitle: '',
      |    announcement: '',
      |    bannerAccent: 'GOLD',
      |    notifEnabled: false,
      |    notifTitle: '',
      |    notifMessage: '',
      |    notifAccent: 'CYAN',
      |    groupJoinEnabled: false,
      |    groupJoinTitle: 'Join Official Group',
      |    groupJoinMessage: '',
      |    groupJoinUrl: '',
      |    forceUpdateUrl: '',
      |    supportUrl: '',
      |    channelUrl: '',
      |    appTitleOverride: '',
      |    appSubtitleOverride: '',
      |    terminalFontSizeSp: 9,
      |    maxTerminalLines: 120,
      |    autoClearTopLogs: true,
      |    terminalLineSpacing: 'NORMAL',
      |    showLineNumbers: false,
      |    terminalWordWrap: false,
      |    showCopyLogBtn: true,
      |    confirmDeleteAccount: true,
      |    lightingMode: 'STANDARD',
      |    vipWingsEnabled: true,
      |    vipWelcomeNote: '',
      |    macro1Label: 'Input 1',
      |    macro1Command: '1',
      |    macro2Label: 'Input 2',
      |    macro2Command: '2',
      |    showLiveCounter: false,
      |    allowFloatingWindow: true,
      |    showQuickMacros: true,
      |    showDeleteAccountBtn: true,
      |    autoScrollTerminal: true,
      |    autoClearOnRestart: false,
      |    compactHeaderMode: false,
      |    pinnedCertHashes: '',
      |    minAppVersionCode: 5,
      |  };
      |}
      |
      |function resolveKvRestConfig() {
      |  const url = (process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '').trim().replace(/\/+$/, '');
      |  const token = (process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '').trim();
      |  return (url && token) ? { url, token } : null;
      |}
      |
      |async function kvGetJson(key) {
      |  const kv = resolveKvRestConfig();
      |  if (!kv) return null;
      |  try {
      |    const resp = await fetch(kv.url + '/get/' + encodeURIComponent(key), {
      |      method: 'GET',
      |      headers: { Authorization: 'Bearer ' + kv.token },
      |      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(2500) : undefined,
      |    });
      |    if (!resp.ok) return null;
      |    const data = await resp.json().catch(() => null);
      |    if (!data || data.result === null || data.result === undefined) return null;
      |    return typeof data.result === 'string' ? JSON.parse(data.result) : data.result;
      |  } catch {
      |    return null;
      |  }
      |}
      |
      |async function kvSetJson(key, value) {
      |  const kv = resolveKvRestConfig();
      |  if (!kv) return false;
      |  try {
      |    const resp = await fetch(kv.url + '/set/' + encodeURIComponent(key), {
      |      method: 'POST',
      |      headers: {
      |        'Content-Type': 'application/json',
      |        Authorization: 'Bearer ' + kv.token,
      |      },
      |      body: JSON.stringify(JSON.stringify(value)),
      |      signal: typeof AbortSignal !== 'undefined' && AbortSignal.timeout ? AbortSignal.timeout(2500) : undefined,
      |    });
      |    return resp.ok;
      |  } catch {
      |    return false;
      |  }
      |}
      |
      |function readTmpStoreSync() {
      |  try {
      |    if (!fs.existsSync(TMP_STORE_PATH)) return null;
      |    const raw = fs.readFileSync(TMP_STORE_PATH, 'utf8');
      |    return raw ? JSON.parse(raw) : null;
      |  } catch {
      |    return null;
      |  }
      |}
      |
      |function writeTmpStoreSync(st) {
      |  try {
      |    const tmp = TMP_STORE_PATH + '.tmp.' + process.pid;
      |    fs.writeFileSync(tmp, JSON.stringify(st), 'utf8');
      |    fs.renameSync(tmp, TMP_STORE_PATH);
      |    return true;
      |  } catch {
      |    return false;
      |  }
      |}
      |
      |function mergeIntoMemStore(src, runtimeAdminEmail = '') {
      |  if (!src || typeof src !== 'object') return;
      |  if (src.vipKeys && typeof src.vipKeys === 'object') {
      |    for (const [k, v] of Object.entries(src.vipKeys)) {
      |      if (!v || typeof v !== 'object') continue;
      |      const prev = memStore.vipKeys[k];
      |      if (!prev || Number(v.updatedAt || 0) >= Number(prev.updatedAt || 0)) {
      |        memStore.vipKeys[k] = v;
      |      }
      |    }
      |  }
      |  if (src.users && typeof src.users === 'object') {
      |    const tmpMap = new Map();
      |    Object.values(memStore.users).forEach(u => upsertUserMerged(tmpMap, u, 'MEM'));
      |    Object.values(src.users).forEach(u => upsertUserMerged(tmpMap, u, 'STORE'));
      |    memStore.users = {};
      |    for (const [id, u] of tmpMap.entries()) {
      |      memStore.users[id] = u;
      |      deviceRegistry.set(id, u);
      |    }
      |  }
      |  if (src.blockedDevices && typeof src.blockedDevices === 'object') {
      |    for (const [id, b] of Object.entries(src.blockedDevices)) {
      |      if (!b || typeof b !== 'object') continue;
      |      const prev = memStore.blockedDevices[id];
      |      if (!prev || Number(b.updatedAt || 0) >= Number(prev.updatedAt || 0)) {
      |        memStore.blockedDevices[id] = b;
      |        if (b.blocked) blockedRegistry.set(id, b); else blockedRegistry.delete(id);
      |      }
      |    }
      |  }
      |  if (src.lockouts && typeof src.lockouts === 'object') {
      |    for (const [id, l] of Object.entries(src.lockouts)) {
      |      if (!l || typeof l !== 'object') continue;
      |      const prev = memStore.lockouts[id];
      |      if (!prev || Number(l.updatedAt || 0) >= Number(prev.updatedAt || 0)) {
      |        memStore.lockouts[id] = l;
      |        lockoutRegistry.set(id, l);
      |      }
      |    }
      |  }
      |  if (src.tamperAlerts && typeof src.tamperAlerts === 'object') {
      |    for (const [aid, a] of Object.entries(src.tamperAlerts)) {
      |      if (!a || typeof a !== 'object') continue;
      |      memStore.tamperAlerts[aid] = a;
      |    }
      |  }
      |  if (Array.isArray(src.tamperDismissed)) {
      |    memStore.tamperDismissed = Array.from(new Set([...memStore.tamperDismissed, ...src.tamperDismissed])).slice(-500);
      |  }
      |  if (src.globalConfig && typeof src.globalConfig === 'object') {
      |    if (Number(src.updatedAt || 0) >= Number(memStore.updatedAt || 0) || !memStore.updatedAt) {
      |      memStore.globalConfig = Object.assign(defaultGlobalConfig(), memStore.globalConfig, src.globalConfig);
      |    }
      |  }
      |  if (src.freePost && typeof src.freePost === 'object') {
      |    if (Number(src.updatedAt || 0) >= Number(memStore.updatedAt || 0) || !memStore.updatedAt) {
      |      memStore.freePost = Object.assign({ enabled: false, title: 'vip key free', content: '', linkUrl: '' }, src.freePost);
      |    }
      |  }
      |  if (src.vault && typeof src.vault === 'object' && src.vault.sealedVaultBlob) {
      |    if (Number(src.vault.vaultVersion || 0) >= Number(memStore.vault.vaultVersion || 0)) {
      |      memStore.vault = Object.assign({}, memStore.vault, src.vault);
      |    }
      |  }
      |  if (src.adminAuth && typeof src.adminAuth === 'object' && src.adminAuth.passwordHash) {
      |    const targetEmail = String(runtimeAdminEmail || '').trim().toLowerCase();
      |    const srcEmail = String(src.adminAuth.adminEmail || '').trim().toLowerCase();
      |    const emailMatches = !targetEmail || !srcEmail || srcEmail === targetEmail;
      |    if (emailMatches) {
      |      const srcVer = Number(src.adminAuth.passwordVersion || 1);
      |      const memVer = Number((memStore.adminAuth && memStore.adminAuth.passwordVersion) || 1);
      |      const srcTs = Number(src.adminAuth.updatedAt || 0);
      |      const memTs = Number((memStore.adminAuth && memStore.adminAuth.updatedAt) || 0);
      |      if (srcVer > memVer || (srcVer === memVer && srcTs >= memTs)) {
      |        memStore.adminAuth = Object.assign({}, memStore.adminAuth, src.adminAuth);
      |      }
      |    }
      |  }
      |  if (Number(src.updatedAt || 0) > Number(memStore.updatedAt || 0)) {
      |    memStore.updatedAt = Number(src.updatedAt || 0);
      |  }
      |}
      |
      |function ensureDefaultAdminAuth(cfg) {
      |  const targetEmail = String((cfg && cfg.adminEmail) || '').trim().toLowerCase();
      |  const envSalt = String(process.env.ARIYAN_ADMIN_PASS_SALT || '').trim();
      |  const envHash = String(process.env.ARIYAN_ADMIN_PASS_HASH || '').trim().toLowerCase();
      |  const seedSalt = (envSalt && /^[a-f0-9]{64}$/.test(envHash)) ? envSalt : DEFAULT_ADMIN_PASS_SALT;
      |  const seedHash = (envSalt && /^[a-f0-9]{64}$/.test(envHash)) ? envHash : DEFAULT_ADMIN_PASS_HASH;
      |  const cur = memStore.adminAuth;
      |  const emailChanged = Boolean(targetEmail && cur && cur.adminEmail && cur.adminEmail.toLowerCase() !== targetEmail);
      |  if (!cur || !cur.passwordHash || emailChanged) {
      |    memStore.adminAuth = {
      |      adminEmail: targetEmail,
      |      passwordSalt: seedSalt,
      |      passwordHash: seedHash,
      |      passwordVersion: 1,
      |      updatedAt: 0,
      |    };
      |  } else if (targetEmail && !cur.adminEmail) {
      |    cur.adminEmail = targetEmail;
      |  }
      |}
      |
      |async function loadStore(force = false, cfg = null) {
      |  const now = Date.now();
      |  const targetEmail = String((cfg && cfg.adminEmail) || '').trim().toLowerCase();
      |  if (!force && storeLoadedAt > 0 && (now - storeLoadedAt) < 15_000) {
      |    ensureDefaultAdminAuth(cfg);
      |    return memStore;
      |  }
      |  const tmpData = readTmpStoreSync();
      |  if (tmpData) mergeIntoMemStore(tmpData, targetEmail);
      |  if (resolveKvRestConfig()) {
      |    const kvData = await kvGetJson(KV_STATE_KEY).catch(() => null);
      |    if (kvData) mergeIntoMemStore(kvData, targetEmail);
      |  }
      |  ensureDefaultAdminAuth(cfg);
      |  storeLoadedAt = now;
      |  return memStore;
      |}
      |
      |async function saveStore() {
      |  memStore.updatedAt = Date.now();
      |  writeTmpStoreSync(memStore);
      |  if (resolveKvRestConfig()) {
      |    await kvSetJson(KV_STATE_KEY, memStore).catch(() => false);
      |  }
      |}
      |
      |function getCallerRateKey(req) {
      |  const fwd = String((req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '').split(',')[0].trim();
      |  const ua = String((req.headers && req.headers['user-agent']) || '').slice(0, 48);
      |  return (fwd || 'anon') + '|' + ua;
      |}
      |
      |function isAdminRateLimited(req) {
      |  const entry = adminFailTracker.get(getCallerRateKey(req));
      |  if (!entry) return false;
      |  if (entry.blockedUntil > Date.now()) return true;
      |  if (entry.blockedUntil > 0 && entry.blockedUntil <= Date.now()) {
      |    adminFailTracker.delete(getCallerRateKey(req));
      |  }
      |  return false;
      |}
      |
      |function recordAdminFail(req) {
      |  const key = getCallerRateKey(req);
      |  const cur = adminFailTracker.get(key) || { count: 0, blockedUntil: 0 };
      |  const count = cur.count + 1;
      |  const blockedUntil = count >= 5 ? (Date.now() + 10 * 60_000) : 0;
      |  adminFailTracker.set(key, { count, blockedUntil });
      |  return { count, locked: blockedUntil > 0 };
      |}
      |
      |function clearAdminFail(req) {
      |  adminFailTracker.delete(getCallerRateKey(req));
      |}
      |
      |function pruneNonces(now) {
      |  if (usedNonces.size < 256) return;
      |  for (const [k, exp] of usedNonces.entries()) {
      |    if (exp <= now) usedNonces.delete(k);
      |  }
      |}
      |
      |function sha256Hex(str) {
      |  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
      |}
      |
      |function sha256Buf(str) {
      |  return crypto.createHash('sha256').update(String(str), 'utf8').digest();
      |}
      |
      |function hmacSha256Hex(secret, msg) {
      |  return crypto.createHmac('sha256', String(secret)).update(String(msg), 'utf8').digest('hex');
      |}
      |
      |function safeEqual(a, b) {
      |  const ab = Buffer.from(String(a || ''), 'utf8');
      |  const bb = Buffer.from(String(b || ''), 'utf8');
      |  if (ab.length === 0 || ab.length !== bb.length) return false;
      |  return crypto.timingSafeEqual(ab, bb);
      |}
      |
      |function hashPasswordWithSalt(password, saltHex) {
      |  return crypto.pbkdf2Sync(String(password), String(saltHex), 31000, 32, 'sha256').toString('hex');
      |}
      |
      |function issueAdminSessionToken(cfg, emailLower, passVer) {
      |  const now = Date.now();
      |  const payloadObj = {
      |    email: String(emailLower || '').toLowerCase(),
      |    ver: Number(passVer || 1),
      |    iat: now,
      |    exp: now + SESSION_TTL_MS,
      |    jti: crypto.randomBytes(16).toString('hex'),
      |  };
      |  const payloadB64 = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
      |  const mac = hmacSha256Hex(cfg.hmacSecret + '|' + cfg.masterKey, 'V5_ADM_TOK|' + payloadB64);
      |  return payloadB64 + '.' + mac;
      |}
      |
      |function verifyAdminSessionToken(cfg, token) {
      |  const raw = String(token || '').trim();
      |  const dot = raw.indexOf('.');
      |  if (dot <= 10 || dot >= raw.length - 10) return null;
      |  const payloadB64 = raw.slice(0, dot);
      |  const mac = raw.slice(dot + 1);
      |  const expectedMac = hmacSha256Hex(cfg.hmacSecret + '|' + cfg.masterKey, 'V5_ADM_TOK|' + payloadB64);
      |  if (!safeEqual(mac, expectedMac)) return null;
      |  try {
      |    const obj = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
      |    if (!obj || typeof obj !== 'object') return null;
      |    if (Number(obj.exp || 0) <= Date.now()) return null;
      |    const curVer = Number((memStore.adminAuth && memStore.adminAuth.passwordVersion) || 1);
      |    if (Number(obj.ver || 0) !== curVer) return null;
      |    if (cfg.adminEmail && String(obj.email || '').toLowerCase() !== cfg.adminEmail.toLowerCase()) return null;
      |    return obj;
      |  } catch {
      |    return null;
      |  }
      |}
      |
      |function isAdminAuthorized(cfg, body) {
      |  const suppliedAdmin = String((body && body.adminSecret) || '').trim();
      |  if (suppliedAdmin && safeEqual(sha256Hex('ARIYAN_V5_ADMIN|' + suppliedAdmin), sha256Hex('ARIYAN_V5_ADMIN|' + cfg.adminSecret))) {
      |    return true;
      |  }
      |  const tok = String((body && body.sessionToken) || '').trim();
      |  if (tok && verifyAdminSessionToken(cfg, tok)) {
      |    return true;
      |  }
      |  return false;
      |}
      |
      |function aesGcmEncrypt(keyBuf, plaintext, aad) {
      |  const iv = crypto.randomBytes(12);
      |  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
      |  if (aad) cipher.setAAD(Buffer.from(aad, 'utf8'));
      |  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
      |  const tag = cipher.getAuthTag();
      |  return { iv: iv.toString('base64'), ct: ct.toString('base64'), tag: tag.toString('base64') };
      |}
      |
      |function aesGcmDecrypt(keyBuf, ivB64, ctB64, tagB64, aad) {
      |  const iv = Buffer.from(String(ivB64 || ''), 'base64');
      |  const ct = Buffer.from(String(ctB64 || ''), 'base64');
      |  const tag = Buffer.from(String(tagB64 || ''), 'base64');
      |  if (iv.length !== 12 || tag.length !== 16 || ct.length === 0) throw new Error('Malformed GCM envelope');
      |  const decipher = crypto.createDecipheriv('aes-256-gcm', keyBuf, iv);
      |  if (aad) decipher.setAAD(Buffer.from(aad, 'utf8'));
      |  decipher.setAuthTag(tag);
      |  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
      |}
      |
      |function masterAesKey(masterSecret) {
      |  return sha256Buf('ARIYAN_V5_MASTER_KEY|' + String(masterSecret).trim());
      |}
      |
      |function sealWithMaster(masterSecret, obj) {
      |  const pack = aesGcmEncrypt(masterAesKey(masterSecret), JSON.stringify(obj), 'ARIYAN_V5_VAULT');
      |  return Buffer.from(JSON.stringify(pack), 'utf8').toString('base64');
      |}
      |
      |function unsealWithMaster(masterSecret, blobB64) {
      |  const raw = JSON.parse(Buffer.from(String(blobB64 || ''), 'base64').toString('utf8'));
      |  const plain = aesGcmDecrypt(masterAesKey(masterSecret), raw.iv, raw.ct, raw.tag, 'ARIYAN_V5_VAULT');
      |  return JSON.parse(plain);
      |}
      |
      |function upsertUserMerged(targetMap, rawUser, fallbackAction) {
      |  if (!rawUser || typeof rawUser !== 'object') return;
      |  const id = String(rawUser.deviceId || rawUser._docId || rawUser.id || '').trim().toLowerCase();
      |  if (!id) return;
      |  const prev = targetMap.get(id);
      |  const curFirst = Number(rawUser.firstSeen || rawUser.firstSeenAt || 0);
      |  const curLast = Number(rawUser.lastSeen || rawUser.lastSeenAt || 0);
      |  const prevFirst = prev ? Number(prev.firstSeen || 0) : 0;
      |  const prevLast = prev ? Number(prev.lastSeen || 0) : 0;
      |  const firstCandidates = [prevFirst, curFirst, prevLast, curLast].filter(v => Number.isFinite(v) && v > 0);
      |  const mergedFirst = firstCandidates.length > 0 ? Math.min(...firstCandidates) : 0;
      |  const mergedLast = Math.max(prevLast || 0, curLast || 0, mergedFirst || 0);
      |  const curIsNewer = !prev || curLast >= prevLast;
      |  const curName = String(rawUser.deviceName || '').trim().slice(0, 120);
      |  const curVer = String(rawUser.appVersion || '').trim().slice(0, 24);
      |  targetMap.set(id, {
      |    deviceId: id,
      |    deviceName: curIsNewer ? (curName || (prev && prev.deviceName) || 'Android Device') : ((prev && prev.deviceName) || curName || 'Android Device'),
      |    appVersion: curIsNewer ? (curVer || (prev && prev.appVersion) || '5.0') : ((prev && prev.appVersion) || curVer || '5.0'),
      |    vipActive: curIsNewer ? Boolean(rawUser.vipActive) : Boolean(prev && prev.vipActive),
      |    vipKeyId: curIsNewer ? String(rawUser.vipKeyId || (prev && prev.vipKeyId) || '') : String((prev && prev.vipKeyId) || ''),
      |    firstSeen: mergedFirst,
      |    lastSeen: mergedLast,
      |    lastAction: curIsNewer
      |      ? String(rawUser.lastAction || fallbackAction || (prev && prev.lastAction) || 'VERCEL')
      |      : String((prev && prev.lastAction) || rawUser.lastAction || fallbackAction || 'VERCEL'),
      |  });
      |}
      |
      |async function parseJsonBody(req) {
      |  if (req.body && typeof req.body === 'object') return req.body;
      |  if (typeof req.body === 'string') {
      |    const s = req.body.trim();
      |    return s ? JSON.parse(s) : {};
      |  }
      |  const chunks = [];
      |  for await (const chunk of req) chunks.push(chunk);
      |  const raw = Buffer.concat(chunks).toString('utf8').trim();
      |  return raw ? JSON.parse(raw) : {};
      |}
      |
      |function sanitizeNotifRecord(src) {
      |  if (!src || typeof src !== 'object') return null;
      |  const allowedAccents = new Set(['GOLD', 'CYAN', 'EMERALD', 'CRIMSON']);
      |  const rawAccent = String(src.notifAccent || src.accent || 'CYAN').trim().toUpperCase();
      |  return {
      |    enabled: Boolean(src.notifEnabled !== undefined ? src.notifEnabled : src.enabled),
      |    title: String(src.notifTitle !== undefined ? src.notifTitle : (src.title || '')).trim().slice(0, 100),
      |    message: String(src.notifMessage !== undefined ? src.notifMessage : (src.message || '')).trim().slice(0, 400),
      |    accent: allowedAccents.has(rawAccent) ? rawAccent : 'CYAN',
      |  };
      |}
      |
      |function resolveActiveRemoteNotif() {
      |  return sanitizeNotifRecord(memStore.globalConfig || {});
      |}
      |
      |function resolveDeviceBlockStatus(deviceId) {
      |  if (!deviceId) return null;
      |  const id = String(deviceId).trim().toLowerCase();
      |  const rec = memStore.blockedDevices[id] || blockedRegistry.get(id) || null;
      |  if (rec && rec.blocked === true) return rec;
      |  return null;
      |}
      |
      |function validateVipAccessForDevice(deviceId, vipKeyId) {
      |  if (!vipKeyId) {
      |    return { valid: false, blocked: false, code: 'VIP_REQUIRED', error: 'VIP Key ID required' };
      |  }
      |  const vipDoc = memStore.vipKeys[vipKeyId] || null;
      |  if (!vipDoc || vipDoc.deleted === true || vipDoc.active !== true) {
      |    return { valid: false, blocked: false, code: 'VIP_REVOKED', error: 'VIP license inactive or deleted' };
      |  }
      |  const redemptions = (vipDoc.redemptions && typeof vipDoc.redemptions === 'object') ? vipDoc.redemptions : {};
      |  const redemptionDoc = redemptions[deviceId] || null;
      |  const legacyMatch = Number(vipDoc.maxUsers || 1) <= 1 && String(vipDoc.usedByDeviceId || '') === deviceId;
      |  if (!redemptionDoc && !legacyMatch) {
      |    return { valid: false, blocked: false, code: 'VIP_NOT_BOUND', error: 'VIP key not redeemed for this device' };
      |  }
      |  const rawDays = Number(vipDoc.durationDays || 0);
      |  const rawHours = Number(vipDoc.durationHours || 0);
      |  if (rawHours > 720 || rawDays > 30) {
      |    return { valid: false, blocked: true, code: 'VIP_LIMIT_EXCEEDED', error: 'VIP license exceeds 30-day (720h) limit; device blocked.' };
      |  }
      |  const durationHours = rawHours > 0 ? Math.min(Math.max(rawHours, 1), 720) : Math.min(Math.max(rawDays || 1, 1), 30) * 24;
      |  const createdMs = Number(vipDoc.createdAt || 0);
      |  const redeemedMs = Number((redemptionDoc && redemptionDoc.redeemedAt) || vipDoc.redeemedAt || 0);
      |  const expiryBaseMs = createdMs > 0 ? createdMs : redeemedMs;
      |  if (expiryBaseMs > 0 && expiryBaseMs + durationHours * 3600_000 <= Date.now()) {
      |    return { valid: false, blocked: false, code: 'VIP_EXPIRED', error: 'VIP license expired' };
      |  }
      |  return {
      |    valid: true,
      |    blocked: false,
      |    code: 'OK',
      |    error: '',
      |    durationHours,
      |    createdMs,
      |    redeemedMs,
      |    expiresAtMs: expiryBaseMs > 0 ? (expiryBaseMs + durationHours * 3600_000) : (Date.now() + durationHours * 3600_000),
      |  };
      |}
      |
      |function sanitizeConfigObject(raw) {
      |  const base = Object.assign(defaultGlobalConfig(), memStore.globalConfig || {}, raw || {});
      |  const accents = new Set(['GOLD', 'CYAN', 'EMERALD', 'CRIMSON']);
      |  const lightings = new Set(['OFF', 'SUBTLE', 'STANDARD', 'TURBO']);
      |  const spacings = new Set(['COMPACT', 'NORMAL', 'RELAXED']);
      |  const bAcc = String(base.bannerAccent || 'GOLD').toUpperCase();
      |  const nAcc = String(base.notifAccent || 'CYAN').toUpperCase();
      |  const lMode = String(base.lightingMode || 'STANDARD').toUpperCase();
      |  const spc = String(base.terminalLineSpacing || 'NORMAL').toUpperCase();
      |  return {
      |    vercelApiUrl: String(base.vercelApiUrl || '').trim().slice(0, 300),
      |    vercelCertPins: String(base.vercelCertPins || '').trim().slice(0, 500),
      |    freeVaultVersion: Math.max(Number(base.freeVaultVersion || memStore.vault.freeVaultVersion || 0), 0),
      |    vipVaultVersion: Math.max(Number(base.vipVaultVersion || memStore.vault.vipVaultVersion || 0), 0),
      |    maintenanceMode: Boolean(base.maintenanceMode),
      |    maintenanceMessage: String(base.maintenanceMessage || '').trim().slice(0, 200),
      |    vipOnlyLaunch: Boolean(base.vipOnlyLaunch),
      |    terminalInputLocked: Boolean(base.terminalInputLocked),
      |    blockNewRedemptions: Boolean(base.blockNewRedemptions),
      |    allowDismissUpdate: Boolean(base.allowDismissUpdate !== false),
      |    forceUpdateTitle: String(base.forceUpdateTitle || '').trim().slice(0, 80),
      |    announcement: String(base.announcement || '').trim().slice(0, 300),
      |    bannerAccent: accents.has(bAcc) ? bAcc : 'GOLD',
      |    notifEnabled: Boolean(base.notifEnabled),
      |    notifTitle: String(base.notifTitle || '').trim().slice(0, 100),
      |    notifMessage: String(base.notifMessage || '').trim().slice(0, 400),
      |    notifAccent: accents.has(nAcc) ? nAcc : 'CYAN',
      |    groupJoinEnabled: Boolean(base.groupJoinEnabled),
      |    groupJoinTitle: String(base.groupJoinTitle || 'Join Official Group').trim().slice(0, 60) || 'Join Official Group',
      |    groupJoinMessage: String(base.groupJoinMessage || '').trim().slice(0, 240),
      |    groupJoinUrl: String(base.groupJoinUrl || '').trim().slice(0, 500),
      |    forceUpdateUrl: String(base.forceUpdateUrl || '').trim().slice(0, 500),
      |    supportUrl: String(base.supportUrl || '').trim().slice(0, 500),
      |    channelUrl: String(base.channelUrl || '').trim().slice(0, 500),
      |    appTitleOverride: String(base.appTitleOverride || '').trim().slice(0, 40),
      |    appSubtitleOverride: String(base.appSubtitleOverride || '').trim().slice(0, 60),
      |    terminalFontSizeSp: Math.min(Math.max(Number(base.terminalFontSizeSp || 9), 8), 16),
      |    maxTerminalLines: Math.min(Math.max(Number(base.maxTerminalLines || 120), 60), 2000),
      |    autoClearTopLogs: Boolean(base.autoClearTopLogs !== false),
      |    terminalLineSpacing: spacings.has(spc) ? spc : 'NORMAL',
      |    showLineNumbers: Boolean(base.showLineNumbers),
      |    terminalWordWrap: Boolean(base.terminalWordWrap),
      |    showCopyLogBtn: Boolean(base.showCopyLogBtn !== false),
      |    confirmDeleteAccount: Boolean(base.confirmDeleteAccount !== false),
      |    lightingMode: lightings.has(lMode) ? lMode : 'STANDARD',
      |    vipWingsEnabled: Boolean(base.vipWingsEnabled !== false),
      |    vipWelcomeNote: String(base.vipWelcomeNote || '').trim().slice(0, 160),
      |    macro1Label: String(base.macro1Label || 'Input 1').trim().slice(0, 24) || 'Input 1',
      |    macro1Command: String(base.macro1Command || '1').trim().slice(0, 64) || '1',
      |    macro2Label: String(base.macro2Label || 'Input 2').trim().slice(0, 24) || 'Input 2',
      |    macro2Command: String(base.macro2Command || '2').trim().slice(0, 64) || '2',
      |    showLiveCounter: Boolean(base.showLiveCounter),
      |    allowFloatingWindow: Boolean(base.allowFloatingWindow !== false),
      |    showQuickMacros: Boolean(base.showQuickMacros !== false),
      |    showDeleteAccountBtn: Boolean(base.showDeleteAccountBtn !== false),
      |    autoScrollTerminal: Boolean(base.autoScrollTerminal !== false),
      |    autoClearOnRestart: Boolean(base.autoClearOnRestart),
      |    compactHeaderMode: Boolean(base.compactHeaderMode),
      |    pinnedCertHashes: String(base.pinnedCertHashes || '').trim().slice(0, 300),
      |    minAppVersionCode: Math.max(Number(base.minAppVersionCode || 5), 5),
      |  };
      |}
      |
      |function resolveAppSyncBundle(hmacSecret, nonce, serverTs) {
      |  const cfgObj = sanitizeConfigObject(memStore.globalConfig || {});
      |  const p = memStore.freePost || {};
      |  const postObj = {
      |    enabled: Boolean(p.enabled),
      |    title: String(p.title || 'vip key free'),
      |    content: String(p.content || ''),
      |    linkUrl: String(p.linkUrl || ''),
      |  };
      |  const appSyncJson = JSON.stringify({ config: cfgObj, post: postObj });
      |  const appSyncSig = hmacSha256Hex(
      |    hmacSecret,
      |    'V5_SYNC|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + sha256Hex(appSyncJson),
      |  );
      |  return { appSyncJson, appSyncSig };
      |}
      |
      |function signNotifBundle(hmacSecret, nonce, notif) {
      |  if (!notif) return {};
      |  const flag = notif.enabled ? '1' : '0';
      |  const sig = hmacSha256Hex(
      |    hmacSecret,
      |    'V5_NOTIF|' + nonce + '|' + flag + '|' + notif.title + '|' + notif.message + '|' + notif.accent,
      |  );
      |  return { notif, notifSig: sig };
      |}
      |
      |function renderBuiltInAdminHtml(cfg) {
      |  const ready = Boolean(cfg.hmacSecret && cfg.requestPass && cfg.adminSecret && cfg.masterKey);
      |  const kvReady = Boolean(resolveKvRestConfig());
      |  const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
      |  return '<!doctype html><html lang="en"><head><meta charset="utf-8"/>' +
      |    '<meta name="viewport" content="width=device-width,initial-scale=1"/>' +
      |    '<title>ARIYAN V5 Shield · Vercel Control Center</title>' +
      |    '<style>' +
      |    ':root{--bg:#060913;--card:#0e1629;--card2:#0a1120;--border:rgba(250,204,21,.28);--gold:#facc15;--cyan:#38bdf8;--green:#34d399;--red:#fb7185;--muted:#94a3b8;}' +
      |    '*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,rgba(56,189,248,.13),transparent 42%),radial-gradient(circle at top left,rgba(250,204,21,.10),transparent 38%),var(--bg);color:#eef2ff;font-family:system-ui,-apple-system,sans-serif;padding:16px;}' +
      |    '.wrap{max-width:960px;margin:0 auto;display:grid;gap:14px;}' +
      |    '.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:16px;box-shadow:0 12px 30px rgba(0,0,0,.35);}' +
      |    '.subcard{background:var(--card2);border:1px solid rgba(56,189,248,.2);border-radius:12px;padding:12px;margin-top:8px;}' +
      |    '.hdr{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;}' +
      |    '.row{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid rgba(148,163,184,.12);font-size:13px;}' +
      |    '.row:last-child{border-bottom:none}' +
      |    '.badge{padding:4px 10px;border-radius:999px;font-weight:800;font-size:10.5px;letter-spacing:.4px;display:inline-block;}' +
      |    '.ok{background:rgba(16,185,129,.16);color:var(--green);border:1px solid rgba(16,185,129,.55);}' +
      |    '.warn{background:rgba(250,204,21,.15);color:var(--gold);border:1px solid rgba(250,204,21,.5);}' +
      |    '.err{background:rgba(244,63,94,.16);color:var(--red);border:1px solid rgba(244,63,94,.55);}' +
      |    '.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:10px;}' +
      |    '.stat{background:var(--card2);border:1px solid rgba(148,163,184,.18);border-radius:12px;padding:10px;text-align:center;}' +
      |    '.stat b{font-size:20px;color:var(--gold);display:block}.stat span{font-size:11px;color:var(--muted)}' +
      |    'h1{margin:0;font-size:18px;color:var(--gold);} h2{margin:0 0 8px;font-size:15px;color:var(--cyan);} h3{margin:12px 0 6px;font-size:13px;color:var(--gold);}' +
      |    '.muted{color:var(--muted);font-size:12px;line-height:1.45;margin:6px 0 0;}' +
      |    '.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:10px;margin-top:8px;}' +
      |    '.grid3{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:8px;}' +
      |    'input,select,textarea{width:100%;border-radius:10px;padding:10px 12px;font-size:13px;margin-top:6px;background:#020617;color:#f8fafc;border:1px solid #334155;}' +
      |    'button{width:100%;border-radius:10px;padding:10px 14px;font-size:13px;margin-top:10px;background:var(--gold);color:#111827;border:none;font-weight:800;cursor:pointer;}' +
      |    'button.sec{background:#1e293b;color:var(--cyan);border:1px solid rgba(56,189,248,.4);}' +
      |    'button.danger{background:rgba(244,63,94,.2);color:var(--red);border:1px solid rgba(244,63,94,.5);}' +
      |    'button.sm{width:auto;margin:0;padding:5px 10px;font-size:11px;border-radius:8px;}' +
      |    '.tabs{display:flex;gap:8px;flex-wrap:wrap;} .tab{width:auto;margin-top:0;padding:8px 12px;font-size:12px;background:#020617;color:var(--muted);border:1px solid #334155;}' +
      |    '.tab.active{background:var(--gold);color:#111827;border-color:var(--gold);}' +
      |    '.item{display:flex;justify-content:space-between;align-items:center;gap:10px;padding:9px 10px;border-radius:10px;background:#050a18;border:1px solid #1e293b;margin-top:8px;flex-wrap:wrap;}' +
      |    '.item-meta{font-size:12px;line-height:1.4;min-width:200px;flex:1}' +
      |    '.actions{display:flex;gap:6px;flex-wrap:wrap;}' +
      |    'pre{background:#020617;border:1px solid #1e293b;border-radius:10px;padding:10px;font-size:11.5px;overflow:auto;color:var(--cyan);white-space:pre-wrap;margin:10px 0 0;max-height:280px;}' +
      |    '.hide{display:none}' +
      |    '</style></head><body><div class="wrap">' +
      |    '<div class="card"><div class="hdr"><div><h1>ARIYAN V5 SHIELD · VERCEL CONTROL CENTER</h1>' +
      |    '<p class="muted">100% Pure-Vercel Backend (Firebase Completely Removed) · VIP Keys, Users, Shield & Vault</p></div>' +
      |    '<span class="badge ' + (ready ? 'ok' : 'err') + '">' + (ready ? 'ARMED & READY' : 'SETUP NEEDED') + '</span></div></div>' +
      |    '<div class="card">' +
      |    '<div class="row"><span>Config Mode</span><strong>' + esc(cfg.configSource) + '</strong></div>' +
      |    '<div class="row"><span>Gateway Protocol</span><strong>REV ' + GATEWAY_REV + ' (3s/50m Enforced)</strong></div>' +
      |    '<div class="row"><span>Storage Engine</span><span class="badge ' + (kvReady ? 'ok' : 'warn') + '">' + (kvReady ? 'VERCEL KV PERSISTENT + TMP' : 'WARM MEMORY + /TMP (Link Vercel KV for cross-instance persistence)') + '</span></div>' +
      |    '<div class="row"><span>Min Supported App</span><strong>V' + MIN_VERSION_CODE + '</strong></div>' +
      |    '</div>' +
      |    '<div id="loginCard" class="card"><h2>Admin Login (Email + Password or Web Passport)</h2>' +
      |    '<p class="muted">Sign in with your Admin Email & Password OR paste your Web Admin Passport (ARIYAN_ADMIN_SECRET).</p>' +
      |    '<div class="grid2"><input id="admEmail" type="email" placeholder="Admin Email (optional if using Passport)"/>' +
      |    '<input id="admPass" type="password" placeholder="Admin Password (if logging in with Email)"/></div>' +
      |    '<input id="sec" type="password" placeholder="OR Web Admin Passport (ARIYAN_ADMIN_SECRET)"/>' +
      |    '<button id="loginBtn">Unlock Vercel Control Center</button><pre id="loginErr" class="hide"></pre></div>' +
      |    '<div id="panelArea" class="hide">' +
      |    '<div class="card"><div class="hdr"><div class="tabs">' +
      |    '<button class="tab active" data-t="tStatus">All Users & Cracks</button>' +
      |    '<button class="tab" data-t="tKeys">VIP Key Manager</button>' +
      |    '<button class="tab" data-t="tDevices">Shield & Alerts</button>' +
      |    '<button class="tab" data-t="tConfig">Messages & Config</button>' +
      |    '<button class="tab" data-t="tSecurity">Vault & Password</button>' +
      |    '</div><button id="logoutBtn" class="tab" style="border-color:rgba(244,63,94,.45);color:#fb7185">Lock</button></div></div>' +
      |    '<div id="tStatus" class="card tabPane"><h2>Overview & All Users Directory</h2>' +
      |    '<div class="stats" id="statsGrid"></div>' +
      |    '<div class="grid2"><input id="dev" placeholder="Inspect Device ID (64-hex)"/><input id="vip" placeholder="Inspect VIP Key ID"/></div>' +
      |    '<button id="btnRefresh">Refresh All Users & Status</button>' +
      |    '<div id="usersList"></div><pre id="outStatus">Loading...</pre></div>' +
      |    '<div id="tKeys" class="card tabPane hide"><h2>VIP Key Manager</h2>' +
      |    '<div class="grid3"><input id="kPrefix" value="ARIYAN" placeholder="Prefix (e.g. ARIYAN)"/><input id="kId" placeholder="Custom Key (optional)"/><input id="kHours" type="number" min="1" max="720" value="168" placeholder="Hours (1-720)"/></div>' +
      |    '<div class="grid3"><input id="kMax" type="number" value="1" placeholder="Max Devices (1-10000)"/><input id="kBulkCount" type="number" min="1" max="50" value="5" placeholder="Bulk Count"/><input id="kNote" placeholder="Note (optional)"/></div>' +
      |    '<div class="grid2"><button id="btnCreateKey">Create Single VIP Key</button><button id="btnBulkKeys" class="sec">Bulk Generate Keys</button></div>' +
      |    '<pre id="outKeys" class="hide"></pre><div id="keysList"></div></div>' +
      |    '<div id="tDevices" class="card tabPane hide"><h2>Device Shield, Lockouts & Tamper Alerts</h2>' +
      |    '<input id="blkId" placeholder="Target Device Shield ID (64-hex)"/><input id="blkReason" placeholder="Block reason (optional)"/>' +
      |    '<div class="grid2"><button id="btnBlockDev" class="danger">Block Device</button><button id="btnUnblockDev" class="sec">Unblock Device</button></div>' +
      |    '<pre id="outDevices" class="hide"></pre><h3>Tamper Alerts</h3><div id="alertsList"></div><h3>Blocked Devices</h3><div id="blockedList"></div><h3>Admin Lockouts</h3><div id="lockoutsList"></div></div>' +
      |    '<div id="tConfig" class="card tabPane hide"><h2>Messages, Group Join, App Config & Free Post</h2>' +
      |    '<div class="grid3"><select id="cMaint"><option value="false">Maintenance: OFF</option><option value="true">Maintenance: ON</option></select>' +
      |    '<select id="cVipOnly"><option value="false">VIP-Only Launch: OFF</option><option value="true">VIP-Only Launch: ON</option></select>' +
      |    '<select id="cPauseRedeem"><option value="false">New Redemptions: OPEN</option><option value="true">New Redemptions: PAUSED</option></select></div>' +
      |    '<div class="grid2"><input id="cAppTitle" placeholder="App Title Override (optional)"/><input id="cAppSub" placeholder="App Subtitle Override (optional)"/></div>' +
      |    '<input id="cAnn" placeholder="Global Announcement Banner"/><input id="cUpd" placeholder="Force Update URL (https://...)"/>' +
      |    '<div class="grid2"><input id="cSupp" placeholder="Support URL (https://...)"/><input id="cChan" placeholder="Channel URL (https://...)"/></div>' +
      |    '<div class="grid2"><select id="cNotifEn"><option value="false">Pop-Up Message: OFF</option><option value="true">Pop-Up Message: ON</option></select>' +
      |    '<select id="cNotifAcc"><option value="CYAN">Accent: CYAN</option><option value="GOLD">Accent: GOLD</option><option value="EMERALD">Accent: EMERALD</option><option value="CRIMSON">Accent: CRIMSON</option></select></div>' +
      |    '<input id="cNotifTitle" placeholder="Broadcast Message Title"/><input id="cNotifMsg" placeholder="Broadcast Message Body"/>' +
      |    '<div class="grid2"><select id="cGrpEn"><option value="false">Group Join Banner: OFF</option><option value="true">Group Join Banner: ON</option></select>' +
      |    '<input id="cGrpTitle" placeholder="Group Title (e.g. Join Official Group)"/></div>' +
      |    '<input id="cGrpMsg" placeholder="Group Join Invite Message"/><input id="cGrpUrl" placeholder="Group Join Link (https://t.me/... or WhatsApp URL)"/>' +
      |    '<button id="btnSaveCfg" class="sec">Save Messages, Group & Remote Config</button>' +
      |    '<hr style="border-color:rgba(148,163,184,.16);margin:14px 0"/>' +
      |    '<div class="grid2"><select id="pEn"><option value="false">Free Key Post: OFF</option><option value="true">Free Key Post: ON</option></select>' +
      |    '<input id="pTitle" placeholder="Free Post Title (e.g. vip key free)"/></div>' +
      |    '<textarea id="pContent" rows="3" placeholder="Free Post Message / Keys"></textarea><input id="pUrl" placeholder="Free Post Action URL (optional)"/>' +
      |    '<button id="btnSavePost" class="sec">Publish Free Post to All Users</button><pre id="outCfg" class="hide"></pre></div>' +
      |    '<div id="tSecurity" class="card tabPane hide"><h2>Archive Vault Passwords & Admin Login Password</h2>' +
      |    '<div class="grid2"><input id="vFree" type="password" placeholder="New File 1 (Free) Password"/><input id="vVip" type="password" placeholder="New File 2 (VIP) Password"/></div>' +
      |    '<button id="btnSaveVault">Seal & Sync Vault Passwords</button>' +
      |    '<hr style="border-color:rgba(148,163,184,.16);margin:14px 0"/>' +
      |    '<div class="grid2"><input id="pCur" type="password" placeholder="Current Admin Password (optional if Passport used)"/><input id="pNew" type="password" placeholder="New Admin Password (min 6 chars)"/></div>' +
      |    '<button id="btnChangePwd" class="sec">Update Admin Login Password</button><pre id="outSec" class="hide"></pre></div>' +
      |    '</div></div>' +
      |    '<script>(function(){' +
      |    'const SK="ariyan_v5_admin_sec", ST="ariyan_v5_admin_tok";' +
      |    'const $=id=>document.getElementById(id);' +
      |    'const esc=s=>String(s||"").replace(/[&<>"\x27]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","\x27":"&#39;"}[c]));' +
      |    'function show(el,val){el.classList.remove("hide");el.textContent=typeof val==="string"?val:JSON.stringify(val,null,2);}' +
      |    'async function callOp(op,payload){' +
      |    'const sec=(sessionStorage.getItem(SK)||$("sec").value||"").trim();' +
      |    'const tok=(sessionStorage.getItem(ST)||"").trim();' +
      |    'const r=await fetch("?op="+encodeURIComponent(op),{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(Object.assign({op,adminSecret:sec,sessionToken:tok},payload||{}))});' +
      |    'const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.error||("HTTP "+r.status));return j;}' +
      |    'function renderDashboard(j){' +
      |    'const t=j.telemetry||{};' +
      |    '$("statsGrid").innerHTML=`<div class="stat"><b>${'$'}{t.allUsersCount||0}</b><span>All Users</span></div><div class="stat"><b>${'$'}{t.vipKeysCount||0}</b><span>VIP Keys</span></div><div class="stat"><b>${'$'}{t.blockedDevicesCount||0}</b><span>Blocked</span></div><div class="stat"><b>${'$'}{t.crackAttemptsCount||0}</b><span>Cracks</span></div><div class="stat"><b>${'$'}{t.lockoutsCount||0}</b><span>Lockouts</span></div>`;' +
      |    'const users=Array.isArray(t.users)?t.users:[];' +
      |    '$("usersList").innerHTML=users.slice(0,100).map(u=>`<div class="item"><div class="item-meta"><b>${'$'}{esc(u.deviceName)}</b> <span class="badge ${'$'}{u.vipActive?"ok":"warn"}">${'$'}{u.vipActive?"VIP":"FREE"}</span><br/><small>${'$'}{esc(u.deviceId)} · v${'$'}{esc(u.appVersion)}</small></div><div class="actions"><button class="sm sec" data-act="block" data-id="${'$'}{esc(u.deviceId)}">Block</button>${'$'}{u.vipActive?`<button class="sm danger" data-act="revvip" data-id="${'$'}{esc(u.deviceId)}">Revoke VIP</button>`:""}</div></div>`).join("")||"<p class=muted>No users checked in yet.</p>";' +
      |    'const keys=Array.isArray(t.vipKeys)?t.vipKeys:[];' +
      |    '$("keysList").innerHTML=keys.map(k=>`<div class="item"><div class="item-meta"><b>${'$'}{esc(k.keyId)}</b> <span class="badge ${'$'}{k.active?"ok":"err"}">${'$'}{k.active?"ACTIVE":"OFF"}</span><br/><small>${'$'}{k.durationHours||((k.durationDays||1)*24)}h · Used ${'$'}{k.usedCount||0}/${'$'}{k.maxUsers||1} · ${'$'}{esc(k.note||"")}</small></div><div class="actions"><button class="sm sec" data-kact="toggle" data-kid="${'$'}{esc(k.keyId)}" data-next="${'$'}{!k.active}">${'$'}{k.active?"Pause":"Activate"}</button><button class="sm sec" data-kact="ext" data-kid="${'$'}{esc(k.keyId)}">+24h</button><button class="sm danger" data-kact="del" data-kid="${'$'}{esc(k.keyId)}">Delete</button></div></div>`).join("")||"<p class=muted>No VIP keys created yet.</p>";' +
      |    'const blks=Array.isArray(t.blockedDevices)?t.blockedDevices:[];' +
      |    '$("blockedList").innerHTML=blks.map(b=>`<div class="item"><div class="item-meta"><b>${'$'}{esc(b.deviceName)}</b> (${'$'}{esc(b.source)})<br/><small>${'$'}{esc(b.deviceId)} · ${'$'}{esc(b.reason)}</small></div><div class="actions"><button class="sm sec" data-bact="unblock" data-id="${'$'}{esc(b.deviceId)}">Unblock</button></div></div>`).join("")||"<p class=muted>No blocked devices.</p>";' +
      |    'const alerts=Array.isArray(t.crackAlerts)?t.crackAlerts:[];' +
      |    '$("alertsList").innerHTML=alerts.map(a=>`<div class="item"><div class="item-meta"><b>${'$'}{esc(a.deviceName)}</b> <span class="badge ${'$'}{a.read?"ok":"err"}">${'$'}{a.read?"READ":"NEW"}</span><br/><small>${'$'}{esc(a.reason)}</small></div><div class="actions"><button class="sm danger" data-aact="del" data-id="${'$'}{esc(a.alertId)}">Dismiss</button></div></div>`).join("")||"<p class=muted>No tamper alerts.</p>";' +
      |    'const locks=Array.isArray(t.lockouts)?t.lockouts:[];' +
      |    '$("lockoutsList").innerHTML=locks.map(l=>`<div class="item"><div class="item-meta"><b>${'$'}{esc(l.deviceName)}</b> (${'$'}{l.failedAttempts}/5)<br/><small>${'$'}{esc(l.deviceId)} · ${'$'}{esc(l.reason)}</small></div><div class="actions"><button class="sm sec" data-lact="unlock" data-id="${'$'}{esc(l.deviceId)}">Unlock</button></div></div>`).join("")||"<p class=muted>No admin lockouts.</p>";' +
      |    '}' +
      |    'async function refreshStatus(){show($("outStatus"),"Syncing...");try{const j=await callOp("panel-status",{deviceId:$("dev").value.trim(),vipKeyId:$("vip").value.trim()});' +
      |    'if(j.globalConfig){const g=j.globalConfig;$("cMaint").value=String(Boolean(g.maintenanceMode));$("cVipOnly").value=String(Boolean(g.vipOnlyLaunch));$("cPauseRedeem").value=String(Boolean(g.blockNewRedemptions));' +
      |    'if(g.appTitleOverride!==undefined)$("cAppTitle").value=g.appTitleOverride;if(g.appSubtitleOverride!==undefined)$("cAppSub").value=g.appSubtitleOverride;' +
      |    'if(g.announcement!==undefined)$("cAnn").value=g.announcement;if(g.forceUpdateUrl!==undefined)$("cUpd").value=g.forceUpdateUrl;' +
      |    'if(g.supportUrl!==undefined)$("cSupp").value=g.supportUrl;if(g.channelUrl!==undefined)$("cChan").value=g.channelUrl;' +
      |    '$("cNotifEn").value=String(Boolean(g.notifEnabled));if(g.notifAccent)$("cNotifAcc").value=g.notifAccent;' +
      |    'if(g.notifTitle!==undefined)$("cNotifTitle").value=g.notifTitle;if(g.notifMessage!==undefined)$("cNotifMsg").value=g.notifMessage;' +
      |    '$("cGrpEn").value=String(Boolean(g.groupJoinEnabled));if(g.groupJoinTitle!==undefined)$("cGrpTitle").value=g.groupJoinTitle;' +
      |    'if(g.groupJoinMessage!==undefined)$("cGrpMsg").value=g.groupJoinMessage;if(g.groupJoinUrl!==undefined)$("cGrpUrl").value=g.groupJoinUrl;}' +
      |    'if(j.freePost){$("pEn").value=String(Boolean(j.freePost.enabled));$("pTitle").value=j.freePost.title||"";$("pContent").value=j.freePost.content||"";$("pUrl").value=j.freePost.linkUrl||"";}' +
      |    'renderDashboard(j);show($("outStatus"),{ok:j.ok,gatewayRev:j.gatewayRev,configSource:j.configSource,vercelVault:j.vercelVault,deviceCheck:j.deviceCheck,vipKeyCheck:j.vipKeyCheck});' +
      |    '$("loginCard").classList.add("hide");$("panelArea").classList.remove("hide");}catch(e){show($("loginErr"),"Login Failed: "+e.message);$("panelArea").classList.add("hide");$("loginCard").classList.remove("hide");}}' +
      |    '$("loginBtn").onclick=async function(){const v=$("sec").value.trim(),em=$("admEmail").value.trim(),pw=$("admPass").value;if(v){sessionStorage.setItem(SK,v);sessionStorage.removeItem(ST);return await refreshStatus();}if(!em||!pw)return show($("loginErr"),"Enter Email+Password OR Passport");try{const r=await fetch("?op=admin-login-web",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({op:"admin-login-web",email:em,password:pw})});const j=await r.json();if(!r.ok||!j.ok)throw new Error(j.error||("HTTP "+r.status));sessionStorage.setItem(ST,j.sessionToken);sessionStorage.removeItem(SK);await refreshStatus();}catch(e){show($("loginErr"),"Login Failed: "+e.message);}};' +
      |    '$("logoutBtn").onclick=function(){sessionStorage.removeItem(SK);sessionStorage.removeItem(ST);location.reload();};' +
      |    '$("btnRefresh").onclick=refreshStatus;' +
      |    'document.querySelectorAll(".tab[data-t]").forEach(btn=>{btn.onclick=function(){' +
      |    'document.querySelectorAll(".tab[data-t]").forEach(b=>b.classList.remove("active"));btn.classList.add("active");' +
      |    'document.querySelectorAll(".tabPane").forEach(p=>p.classList.add("hide"));$(btn.getAttribute("data-t")).classList.remove("hide");};});' +
      |    'async function runAct(action,data,outId){if(outId)show($(outId),"Working...");try{const r=await callOp("panel-action",{action,data});if(r.sessionToken&&sessionStorage.getItem(ST)){sessionStorage.setItem(ST,r.sessionToken);}if(outId)show($(outId),r);await refreshStatus();}catch(e){if(outId)show($(outId),"Error: "+e.message);}}' +
      |    '$("btnCreateKey").onclick=()=>runAct("create-vip-key",{keyId:$("kId").value.trim(),keyPrefix:$("kPrefix").value.trim(),durationHours:Number($("kHours").value||168),maxUsers:Number($("kMax").value||1),note:$("kNote").value.trim()},"outKeys");' +
      |    '$("btnBulkKeys").onclick=()=>runAct("bulk-create-vip-keys",{count:Number($("kBulkCount").value||5),keyPrefix:$("kPrefix").value.trim(),durationHours:Number($("kHours").value||168),maxUsers:Number($("kMax").value||1),note:$("kNote").value.trim()},"outKeys");' +
      |    '$("btnBlockDev").onclick=()=>runAct("block-device",{deviceId:$("blkId").value.trim(),blocked:true,reason:$("blkReason").value.trim()},"outDevices");' +
      |    '$("btnUnblockDev").onclick=()=>runAct("block-device",{deviceId:$("blkId").value.trim(),blocked:false,reason:""},"outDevices");' +
      |    '$("btnSaveCfg").onclick=()=>runAct("update-config",{maintenanceMode:$("cMaint").value==="true",vipOnlyLaunch:$("cVipOnly").value==="true",blockNewRedemptions:$("cPauseRedeem").value==="true",appTitleOverride:$("cAppTitle").value.trim(),appSubtitleOverride:$("cAppSub").value.trim(),announcement:$("cAnn").value.trim(),forceUpdateUrl:$("cUpd").value.trim(),supportUrl:$("cSupp").value.trim(),channelUrl:$("cChan").value.trim(),notifEnabled:$("cNotifEn").value==="true",notifAccent:$("cNotifAcc").value,notifTitle:$("cNotifTitle").value.trim(),notifMessage:$("cNotifMsg").value.trim(),groupJoinEnabled:$("cGrpEn").value==="true",groupJoinTitle:$("cGrpTitle").value.trim(),groupJoinMessage:$("cGrpMsg").value.trim(),groupJoinUrl:$("cGrpUrl").value.trim()},"outCfg");' +
      |    '$("btnSavePost").onclick=()=>runAct("publish-post",{enabled:$("pEn").value==="true",title:$("pTitle").value.trim(),content:$("pContent").value.trim(),linkUrl:$("pUrl").value.trim()},"outCfg");' +
      |    '$("btnSaveVault").onclick=()=>runAct("seal-passwords",{freePass:$("vFree").value.trim(),vipPass:$("vVip").value.trim()},"outSec");' +
      |    '$("btnChangePwd").onclick=()=>runAct("change-admin-password",{currentPassword:$("pCur").value,newPassword:$("pNew").value},"outSec");' +
      |    'document.body.addEventListener("click",e=>{const b=e.target;if(b.dataset.act==="block")runAct("block-device",{deviceId:b.dataset.id,blocked:true,reason:"Blocked via Web Admin"},"outStatus");' +
      |    'if(b.dataset.act==="revvip")runAct("revoke-user-vip",{deviceId:b.dataset.id},"outStatus");' +
      |    'if(b.dataset.kact==="toggle")runAct("toggle-vip-key",{keyId:b.dataset.kid,active:b.dataset.next==="true"},"outKeys");' +
      |    'if(b.dataset.kact==="ext")runAct("extend-vip-key",{keyId:b.dataset.kid,extraHours:24},"outKeys");' +
      |    'if(b.dataset.kact==="del")runAct("delete-vip-key",{keyId:b.dataset.kid},"outKeys");' +
      |    'if(b.dataset.bact==="unblock")runAct("block-device",{deviceId:b.dataset.id,blocked:false,reason:""},"outDevices");' +
      |    'if(b.dataset.aact==="del")runAct("delete-tamper-alert",{alertId:b.dataset.id},"outDevices");' +
      |    'if(b.dataset.lact==="unlock")runAct("unlock-lockout",{deviceId:b.dataset.id},"outDevices");});' +
      |    'if(sessionStorage.getItem(SK)||sessionStorage.getItem(ST)){refreshStatus();}' +
      |    '})();</script></body></html>';
      |}
      |
      |module.exports = async function handler(req, res) {
      |  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
      |  const cfg = resolveRuntimeConfig();
      |  const { adminEmail, hmacSecret, requestPass, adminSecret, masterKey, allowedCertsRaw, configSource } = cfg;
      |
      |  if (req.method === 'GET') {
      |    const wantsJson = (req.query && req.query.format === 'json') ||
      |      !String((req.headers && req.headers.accept) || '').includes('text/html');
      |    if (!wantsJson) {
      |      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      |      return res.status(200).send(renderBuiltInAdminHtml(cfg));
      |    }
      |    res.setHeader('Content-Type', 'application/json; charset=utf-8');
      |    return res.status(200).json({
      |      ok: true,
      |      service: 'ARIYAN_V5_SHIELD',
      |      backendMode: 'VERCEL_PURE',
      |      gatewayRev: GATEWAY_REV,
      |      minVersionCode: MIN_VERSION_CODE,
      |      secretsConfigured: Boolean(hmacSecret && requestPass && adminSecret && masterKey),
      |      masterKeyReady: Boolean(masterKey),
      |      kvConfigured: Boolean(resolveKvRestConfig()),
      |      configSource,
      |      ts: Date.now(),
      |    });
      |  }
      |
      |  res.setHeader('Content-Type', 'application/json; charset=utf-8');
      |  if (req.method !== 'POST') {
      |    return res.status(405).json({ ok: false, error: 'Method not allowed' });
      |  }
      |  if (!hmacSecret || !requestPass || !adminSecret || !masterKey) {
      |    return res.status(503).json({
      |      ok: false,
      |      gatewayRev: GATEWAY_REV,
      |      masterKeyReady: Boolean(masterKey),
      |      configSource,
      |      error: 'Server environment secrets incomplete.',
      |    });
      |  }
      |
      |  let body;
      |  try {
      |    body = await parseJsonBody(req);
      |  } catch {
      |    return res.status(400).json({ ok: false, error: 'Invalid JSON body' });
      |  }
      |  await loadStore(false, cfg);
      |  const op = String((req.query && req.query.op) || body.op || '').trim();
      |
      |  if (op === 'admin-login-web') {
      |    if (isAdminRateLimited(req)) {
      |      return res.status(429).json({ ok: false, code: 'RATE_LIMITED', error: 'Too many failed attempts. Try again in 10 minutes.' });
      |    }
      |    const emailIn = String(body.email || '').trim().toLowerCase();
      |    const passIn = String(body.password || '');
      |    if (!adminEmail || emailIn !== adminEmail) {
      |      const failInfo = recordAdminFail(req);
      |      return res.status(failInfo.locked ? 429 : 403).json({ ok: false, code: 'NOT_ADMIN_EMAIL', error: 'Not authorized admin email' });
      |    }
      |    if (passIn.length < 6) {
      |      return res.status(400).json({ ok: false, code: 'WEAK_PASSWORD', error: 'Password must be at least 6 characters' });
      |    }
      |    ensureDefaultAdminAuth(cfg);
      |    if (!memStore.adminAuth || !memStore.adminAuth.passwordHash) {
      |      return res.status(503).json({ ok: false, code: 'PASS_NOT_CONFIGURED', error: 'Admin password hash not configured on server' });
      |    }
      |    const candidate = hashPasswordWithSalt(passIn, memStore.adminAuth.passwordSalt);
      |    if (!safeEqual(candidate, memStore.adminAuth.passwordHash)) {
      |      const failInfo = recordAdminFail(req);
      |      return res.status(failInfo.locked ? 429 : 403).json({ ok: false, code: 'WRONG_PASSWORD', error: 'Incorrect admin password' });
      |    }
      |    clearAdminFail(req);
      |    const token = issueAdminSessionToken(cfg, emailIn, memStore.adminAuth.passwordVersion);
      |    return res.status(200).json({ ok: true, sessionToken: token, adminEmail: emailIn, passwordVersion: memStore.adminAuth.passwordVersion });
      |  }
      |
      |  if (op === 'panel-status') {
      |    if (isAdminRateLimited(req)) {
      |      return res.status(429).json({ ok: false, error: 'Too many failed Admin attempts. Try again in 10 minutes.' });
      |    }
      |    if (!isAdminAuthorized(cfg, body)) {
      |      const failInfo = recordAdminFail(req);
      |      return res.status(failInfo.locked ? 429 : 403).json({
      |        ok: false,
      |        code: 'INVALID_SESSION',
      |        error: failInfo.locked ? 'Too many failed attempts; locked 10m.' : 'Admin authorization failed',
      |      });
      |    }
      |    clearAdminFail(req);
      |    if (Boolean(body.force)) await loadStore(true, cfg);
      |
      |    const kvUsersRaw = await kvGetJson(KV_USERS_KEY).catch(() => null);
      |    const mergedUsers = new Map();
      |    Object.values(memStore.users || {}).forEach(u => upsertUserMerged(mergedUsers, u, 'VERCEL'));
      |    if (Array.isArray(kvUsersRaw)) kvUsersRaw.forEach(u => upsertUserMerged(mergedUsers, u, 'KV'));
      |    if (Array.isArray(body.knownUsers)) body.knownUsers.forEach(u => upsertUserMerged(mergedUsers, u, 'CLIENT_CACHE'));
      |    for (const [, u] of deviceRegistry.entries()) upsertUserMerged(mergedUsers, u, 'VERCEL');
      |    for (const [id, u] of mergedUsers.entries()) {
      |      memStore.users[id] = u;
      |      deviceRegistry.set(id, u);
      |    }
      |    const sortedUsers = Array.from(mergedUsers.values())
      |      .sort((a, b) => Number(b.lastSeen || 0) - Number(a.lastSeen || 0));
      |    if (sortedUsers.length > 0 && resolveKvRestConfig()) {
      |      await kvSetJson(KV_USERS_KEY, sortedUsers.slice(0, 2000)).catch(() => false);
      |    }
      |
      |    const nowMs = Date.now();
      |    const vipKeysList = Object.values(memStore.vipKeys || {})
      |      .filter(k => k && !k.deleted)
      |      .filter(k => {
      |        const cMs = Number(k.createdAt || 0);
      |        const hrs = Number(k.durationHours || ((k.durationDays || 1) * 24));
      |        return !(cMs > 0 && nowMs >= cMs + hrs * 3600_000);
      |      })
      |      .sort((a, b) => Number(b.createdAt || 0) - Number(a.createdAt || 0))
      |      .map(k => Object.assign({}, k, {
      |        redemptions: undefined,
      |        redemptionCount: k.redemptions ? Object.keys(k.redemptions).length : Number(k.usedCount || 0),
      |      }));
      |
      |    const blockedList = Object.values(memStore.blockedDevices || {})
      |      .filter(b => b && b.blocked === true)
      |      .sort((a, b) => Number(b.updatedAt || b.blockedAt || 0) - Number(a.updatedAt || a.blockedAt || 0));
      |
      |    const dismissedSet = new Set(memStore.tamperDismissed || []);
      |    const crackMap = new Map();
      |    Object.values(memStore.tamperAlerts || {}).forEach(c => {
      |      if (c && c.alertId && !dismissedSet.has(c.alertId)) crackMap.set(c.alertId, c);
      |    });
      |    crackRegistry.forEach(c => {
      |      if (c && c.alertId && !dismissedSet.has(c.alertId) && !crackMap.has(c.alertId)) crackMap.set(c.alertId, c);
      |    });
      |    const crackList = Array.from(crackMap.values())
      |      .sort((a, b) => Number(b.createdAt || b.ts || 0) - Number(a.createdAt || a.ts || 0))
      |      .slice(0, 100);
      |
      |    const lockoutList = Object.values(memStore.lockouts || {})
      |      .sort((a, b) => Number(b.lockedAt || b.lastAttemptAt || 0) - Number(a.lockedAt || a.lastAttemptAt || 0));
      |
      |    let vaultUnsealable = false;
      |    let unsealedPlain = null;
      |    const vaultRec = memStore.vault || {};
      |    if (vaultRec.sealedVaultBlob) {
      |      try {
      |        unsealedPlain = unsealWithMaster(masterKey, String(vaultRec.sealedVaultBlob));
      |        vaultUnsealable = Boolean(unsealedPlain && (unsealedPlain.freePass || unsealedPlain.vipPass));
      |      } catch {
      |        vaultUnsealable = false;
      |      }
      |    }
      |    const includePlain = Boolean(body.includeVaultPlain && unsealedPlain);
      |    const lookupDeviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const lookupVipKey = String(body.vipKeyId || '').trim();
      |    const vipDoc = lookupVipKey ? (memStore.vipKeys[lookupVipKey] || null) : null;
      |    const resolvedBan = lookupDeviceId ? resolveDeviceBlockStatus(lookupDeviceId) : null;
      |
      |    return res.status(200).json({
      |      ok: true,
      |      backendMode: 'VERCEL_PURE',
      |      gatewayRev: GATEWAY_REV,
      |      configSource,
      |      kvConfigured: Boolean(resolveKvRestConfig()),
      |      minVersionCode: MIN_VERSION_CODE,
      |      telemetry: {
      |        allUsersCount: sortedUsers.length,
      |        activeUsersCount: sortedUsers.length,
      |        vipKeysCount: vipKeysList.length,
      |        blockedDevicesCount: blockedList.length,
      |        crackAttemptsCount: crackList.length,
      |        lockoutsCount: lockoutList.length,
      |        users: sortedUsers,
      |        vipKeys: vipKeysList,
      |        blockedDevices: blockedList,
      |        crackAlerts: crackList,
      |        lockouts: lockoutList.slice(0, 100),
      |      },
      |      globalConfig: sanitizeConfigObject(memStore.globalConfig || {}),
      |      freePost: Object.assign({ enabled: false, title: 'vip key free', content: '', linkUrl: '' }, memStore.freePost || {}),
      |      vercelVault: {
      |        sealedPresent: Boolean(vaultRec.sealedVaultBlob),
      |        vaultVersion: Number(vaultRec.vaultVersion || 0),
      |        freeVaultVersion: Number(vaultRec.freeVaultVersion || 0),
      |        vipVaultVersion: Number(vaultRec.vipVaultVersion || 0),
      |        masterKeyUnsealOk: vaultUnsealable,
      |        hasFreePassword: Boolean(unsealedPlain && unsealedPlain.freePass),
      |        hasVipPassword: Boolean(unsealedPlain && unsealedPlain.vipPass),
      |        freePassword: includePlain ? String(unsealedPlain.freePass || '') : '',
      |        vipPassword: includePlain ? String(unsealedPlain.vipPass || '') : '',
      |      },
      |      deviceCheck: lookupDeviceId ? {
      |        deviceId: lookupDeviceId,
      |        blocked: Boolean(resolvedBan),
      |        reason: String((resolvedBan && resolvedBan.reason) || ''),
      |      } : null,
      |      vipKeyCheck: lookupVipKey ? {
      |        vipKeyId: lookupVipKey,
      |        exists: Boolean(vipDoc),
      |        active: Boolean(vipDoc && vipDoc.active === true && vipDoc.deleted !== true),
      |        usedCount: Number((vipDoc && vipDoc.usedCount) || 0),
      |        maxUsers: Number((vipDoc && vipDoc.maxUsers) || 1),
      |      } : null,
      |      ts: nowMs,
      |    });
      |  }
      |
      |  if (op === 'panel-action') {
      |    if (isAdminRateLimited(req)) {
      |      return res.status(429).json({ ok: false, error: 'Too many failed Admin attempts. Try again in 10 minutes.' });
      |    }
      |    if (!isAdminAuthorized(cfg, body)) {
      |      const failInfo = recordAdminFail(req);
      |      return res.status(failInfo.locked ? 429 : 403).json({
      |        ok: false,
      |        code: 'INVALID_SESSION',
      |        error: failInfo.locked ? 'Too many failed attempts; locked 10m.' : 'Admin authorization failed',
      |      });
      |    }
      |    clearAdminFail(req);
      |    const action = String(body.action || '').trim();
      |    const data = (body.data && typeof body.data === 'object') ? body.data : {};
      |    try {
      |      if (action === 'create-vip-key') {
      |        const rawHrs = Number(data.durationHours || 0);
      |        const rawDays = Number(data.durationDays || 0);
      |        if (rawHrs > 720 || rawDays > 30) {
      |          return res.status(400).json({ ok: false, error: 'VIP key maximum limit is 30 days (720 hours).' });
      |        }
      |        const safeHours = rawHrs > 0 ? Math.min(Math.max(rawHrs, 1), 720) : (Math.min(Math.max(rawDays || 7, 1), 30) * 24);
      |        const safeDays = Math.ceil(safeHours / 24);
      |        const maxUsers = Math.min(Math.max(Number(data.maxUsers || 1), 1), 10000);
      |        const prefix = String(data.keyPrefix || 'ARIYAN').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12) || 'ARIYAN';
      |        const rawKey = String(data.keyId || '').trim().replace(/\s+/g, '-').replace(/[^a-zA-Z0-9_-]/g, '');
      |        const keyId = rawKey || (prefix + '-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase());
      |        if (keyId.length < 4 || keyId.length > 64) {
      |          return res.status(400).json({ ok: false, error: 'Key must be 4-64 characters.' });
      |        }
      |        const nowMs = Date.now();
      |        memStore.vipKeys[keyId] = {
      |          keyId,
      |          active: true,
      |          deleted: false,
      |          durationDays: safeDays,
      |          durationHours: safeHours,
      |          maxUsers,
      |          usedCount: 0,
      |          used: false,
      |          note: String(data.note || '').trim().slice(0, 160),
      |          vipVaultVersion: Number((memStore.vault && memStore.vault.vipVaultVersion) || 0),
      |          createdAt: nowMs,
      |          updatedAt: nowMs,
      |          redemptions: {},
      |        };
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, keyId, durationHours: safeHours, durationDays: safeDays, maxUsers });
      |      }
      |      if (action === 'bulk-create-vip-keys') {
      |        const rawHrs = Number(data.durationHours || 0);
      |        const rawDays = Number(data.durationDays || 0);
      |        if (rawHrs > 720 || rawDays > 30) {
      |          return res.status(400).json({ ok: false, error: 'VIP key maximum limit is 30 days (720 hours).' });
      |        }
      |        const count = Math.min(Math.max(Number(data.count || 5), 1), 50);
      |        const safeHours = rawHrs > 0 ? Math.min(Math.max(rawHrs, 1), 720) : (Math.min(Math.max(rawDays || 1, 1), 30) * 24);
      |        const safeDays = Math.ceil(safeHours / 24);
      |        const maxUsers = Math.min(Math.max(Number(data.maxUsers || 1), 1), 10000);
      |        const prefix = String(data.keyPrefix || 'ARIYAN').trim().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 12) || 'ARIYAN';
      |        const note = String(data.note || '').trim().slice(0, 160);
      |        const createdKeys = [];
      |        const nowMs = Date.now();
      |        for (let i = 0; i < count; i++) {
      |          const keyId = prefix + '-' + crypto.randomBytes(2).toString('hex').toUpperCase() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
      |          createdKeys.push(keyId);
      |          memStore.vipKeys[keyId] = {
      |            keyId,
      |            active: true,
      |            deleted: false,
      |            durationDays: safeDays,
      |            durationHours: safeHours,
      |            maxUsers,
      |            usedCount: 0,
      |            used: false,
      |            note,
      |            vipVaultVersion: Number((memStore.vault && memStore.vault.vipVaultVersion) || 0),
      |            createdAt: nowMs,
      |            updatedAt: nowMs,
      |            redemptions: {},
      |          };
      |        }
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, createdKeys });
      |      }
      |      if (action === 'toggle-vip-key') {
      |        const keyId = String(data.keyId || '').trim();
      |        const k = memStore.vipKeys[keyId];
      |        if (!k || k.deleted) return res.status(404).json({ ok: false, error: 'VIP key not found' });
      |        k.active = Boolean(data.active);
      |        k.updatedAt = Date.now();
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, keyId, active: k.active });
      |      }
      |      if (action === 'extend-vip-key') {
      |        const keyId = String(data.keyId || '').trim();
      |        const k = memStore.vipKeys[keyId];
      |        if (!k || k.deleted) return res.status(404).json({ ok: false, error: 'VIP key not found' });
      |        const curHrs = Number(k.durationHours || ((k.durationDays || 1) * 24));
      |        const extra = Math.min(Math.max(Number(data.extraHours || 24), 1), 720);
      |        if (curHrs + extra > 720) {
      |          return res.status(400).json({ ok: false, error: 'VIP key cannot exceed 30 days (720 hours).' });
      |        }
      |        k.durationHours = curHrs + extra;
      |        k.durationDays = Math.ceil(k.durationHours / 24);
      |        k.active = true;
      |        k.updatedAt = Date.now();
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, keyId, durationHours: k.durationHours });
      |      }
      |      if (action === 'add-vip-slots') {
      |        const keyId = String(data.keyId || '').trim();
      |        const k = memStore.vipKeys[keyId];
      |        if (!k || k.deleted) return res.status(404).json({ ok: false, error: 'VIP key not found' });
      |        const extra = Math.min(Math.max(Number(data.extraSlots || 1), 1), 1000);
      |        k.maxUsers = Math.min(Number(k.maxUsers || 1) + extra, 10000);
      |        k.used = Number(k.usedCount || 0) >= k.maxUsers;
      |        k.active = true;
      |        k.updatedAt = Date.now();
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, keyId, maxUsers: k.maxUsers });
      |      }
      |      if (action === 'delete-vip-key') {
      |        const keyId = String(data.keyId || '').trim();
      |        if (memStore.vipKeys[keyId]) {
      |          memStore.vipKeys[keyId].active = false;
      |          memStore.vipKeys[keyId].deleted = true;
      |          memStore.vipKeys[keyId].updatedAt = Date.now();
      |          await saveStore();
      |        }
      |        return res.status(200).json({ ok: true, action, keyId, deleted: true });
      |      }
      |      if (action === 'revoke-user-vip') {
      |        const devId = String(data.deviceId || '').trim().toLowerCase();
      |        if (memStore.users[devId]) {
      |          memStore.users[devId].vipActive = false;
      |          memStore.users[devId].vipKeyId = '';
      |          const reg = deviceRegistry.get(devId);
      |          if (reg) {
      |            reg.vipActive = false;
      |            reg.vipKeyId = '';
      |          }
      |          await saveStore();
      |        }
      |        return res.status(200).json({ ok: true, action, deviceId: devId, revoked: true });
      |      }
      |      if (action === 'block-device') {
      |        const devId = String(data.deviceId || '').trim().toLowerCase();
      |        if (!/^[a-f0-9]{64}$/.test(devId)) {
      |          return res.status(400).json({ ok: false, error: 'Valid 64-hex Device ID required' });
      |        }
      |        const blocked = Boolean(data.blocked);
      |        const devName = String(data.deviceName || 'Web-Admin-Managed').trim().slice(0, 120) || 'Web-Admin-Managed';
      |        const nowMs = Date.now();
      |        const reason = blocked ? String(data.reason || 'Blocked by Admin').slice(0, 180) : '';
      |        const rec = {
      |          deviceId: devId,
      |          deviceName: devName,
      |          blocked,
      |          reason,
      |          source: blocked ? 'ADMIN' : 'ADMIN_UNBLOCK',
      |          blockedAt: blocked ? nowMs : 0,
      |          updatedAt: nowMs,
      |        };
      |        if (blocked) {
      |          memStore.blockedDevices[devId] = rec;
      |          blockedRegistry.set(devId, rec);
      |        } else {
      |          delete memStore.blockedDevices[devId];
      |          blockedRegistry.delete(devId);
      |        }
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, deviceId: devId, blocked });
      |      }
      |      if (action === 'mark-tamper-read') {
      |        const alertId = String(data.alertId || '').trim();
      |        if (!alertId) return res.status(400).json({ ok: false, error: 'Alert ID required' });
      |        if (memStore.tamperAlerts[alertId]) {
      |          memStore.tamperAlerts[alertId].read = true;
      |          memStore.tamperAlerts[alertId].updatedAt = Date.now();
      |        }
      |        crackRegistry.forEach(c => { if (c && c.alertId === alertId) c.read = true; });
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, alertId, read: true });
      |      }
      |      if (action === 'delete-tamper-alert') {
      |        const alertId = String(data.alertId || '').trim();
      |        if (!alertId) return res.status(400).json({ ok: false, error: 'Alert ID required' });
      |        delete memStore.tamperAlerts[alertId];
      |        memStore.tamperDismissed = Array.from(new Set([...(memStore.tamperDismissed || []), alertId])).slice(-500);
      |        for (let i = crackRegistry.length - 1; i >= 0; i--) {
      |          if (crackRegistry[i] && crackRegistry[i].alertId === alertId) crackRegistry.splice(i, 1);
      |        }
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, alertId, deleted: true });
      |      }
      |      if (action === 'unlock-lockout') {
      |        const devId = String(data.deviceId || '').trim().toLowerCase();
      |        if (!/^[a-f0-9]{64}$/.test(devId)) {
      |          return res.status(400).json({ ok: false, error: 'Valid 64-hex Device ID required' });
      |        }
      |        const devName = String(data.deviceName || 'Android Device').trim().slice(0, 120) || 'Android Device';
      |        const nowMs = Date.now();
      |        const rec = {
      |          deviceId: devId,
      |          deviceName: devName,
      |          failedAttempts: 0,
      |          locked: false,
      |          reason: 'Unlocked by Admin',
      |          lastAttemptAt: nowMs,
      |          lockedAt: 0,
      |          updatedAt: nowMs,
      |        };
      |        memStore.lockouts[devId] = rec;
      |        lockoutRegistry.set(devId, rec);
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, deviceId: devId, unlocked: true });
      |      }
      |      if (action === 'update-config') {
      |        memStore.globalConfig = sanitizeConfigObject(data);
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, saved: true, globalConfig: memStore.globalConfig });
      |      }
      |      if (action === 'publish-post') {
      |        memStore.freePost = {
      |          enabled: Boolean(data.enabled),
      |          title: String(data.title || 'vip key free').trim().slice(0, 100),
      |          content: String(data.content || '').trim().slice(0, 1000),
      |          linkUrl: String(data.linkUrl || '').trim().slice(0, 500),
      |          updatedAt: Date.now(),
      |        };
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, saved: true, freePost: memStore.freePost });
      |      }
      |      if (action === 'seal-passwords') {
      |        const freePass = String(data.freePass || '').trim();
      |        const vipPass = String(data.vipPass || '').trim();
      |        if (!freePass || !vipPass) {
      |          return res.status(400).json({ ok: false, error: 'Both Free and VIP passwords required' });
      |        }
      |        const nextFree = Math.max(Number(memStore.vault.freeVaultVersion || memStore.globalConfig.freeVaultVersion || 0), 0) + 1;
      |        const nextVip = Math.max(Number(memStore.vault.vipVaultVersion || memStore.globalConfig.vipVaultVersion || 0), 0) + 1;
      |        const sealed = sealWithMaster(masterKey, { freePass, vipPass, vaultVersion: nextVip });
      |        memStore.vault = { sealedVaultBlob: sealed, vaultVersion: nextVip, freeVaultVersion: nextFree, vipVaultVersion: nextVip };
      |        memStore.globalConfig.freeVaultVersion = nextFree;
      |        memStore.globalConfig.vipVaultVersion = nextVip;
      |        await saveStore();
      |        return res.status(200).json({ ok: true, action, vaultVersion: nextVip, freeVaultVersion: nextFree, vipVaultVersion: nextVip });
      |      }
      |      if (action === 'change-admin-password') {
      |        const curPass = String(data.currentPassword || '');
      |        const newPass = String(data.newPassword || '');
      |        if (newPass.length < 6) return res.status(400).json({ ok: false, error: 'New password must be at least 6 characters.' });
      |        const usedPassport = Boolean(String(body.adminSecret || '').trim() && safeEqual(sha256Hex('ARIYAN_V5_ADMIN|' + body.adminSecret.trim()), sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret)));
      |        const hasToken = Boolean(String(body.sessionToken || '').trim());
      |        ensureDefaultAdminAuth(cfg);
      |        if ((!usedPassport || hasToken || curPass.length > 0) && memStore.adminAuth && memStore.adminAuth.passwordHash) {
      |          const chk = hashPasswordWithSalt(curPass, memStore.adminAuth.passwordSalt);
      |          if (!safeEqual(chk, memStore.adminAuth.passwordHash)) {
      |            return res.status(403).json({ ok: false, error: 'Current password is incorrect.' });
      |          }
      |        }
      |        const salt = crypto.randomBytes(16).toString('hex');
      |        const nextVer = Number((memStore.adminAuth && memStore.adminAuth.passwordVersion) || 1) + 1;
      |        memStore.adminAuth = {
      |          adminEmail: adminEmail || (memStore.adminAuth && memStore.adminAuth.adminEmail) || '',
      |          passwordSalt: salt,
      |          passwordHash: hashPasswordWithSalt(newPass, salt),
      |          passwordVersion: nextVer,
      |          updatedAt: Date.now(),
      |        };
      |        await saveStore();
      |        const newToken = issueAdminSessionToken(cfg, memStore.adminAuth.adminEmail, nextVer);
      |        return res.status(200).json({ ok: true, action, passwordVersion: nextVer, sessionToken: newToken });
      |      }
      |      return res.status(400).json({ ok: false, error: 'Unknown panel action' });
      |    } catch (err) {
      |      return res.status(400).json({ ok: false, error: err.message || 'Action failed' });
      |    }
      |  }
      |
      |  const versionCode = Number(req.headers['x-ariyan-version'] || body.versionCode || 0);
      |  const ts = Number(req.headers['x-ariyan-ts'] || body.ts || 0);
      |  const nonce = String(req.headers['x-ariyan-nonce'] || body.nonce || '').trim();
      |  const sig = String(req.headers['x-ariyan-sig'] || '').trim();
      |
      |  if (!Number.isFinite(versionCode) || versionCode < MIN_VERSION_CODE) {
      |    return res.status(426).json({ ok: false, code: 'UPGRADE_V5', error: 'V5 or newer required' });
      |  }
      |  const now = Date.now();
      |  if (!Number.isFinite(ts) || Math.abs(now - ts) > MAX_CLOCK_SKEW_MS || nonce.length < 16) {
      |    return res.status(401).json({ ok: false, code: 'EXPIRED_NONCE', error: 'Expired or invalid timestamp/nonce' });
      |  }
      |  pruneNonces(now);
      |  if (usedNonces.has(nonce)) {
      |    return res.status(409).json({ ok: false, code: 'REPLAY', error: 'Replay detected' });
      |  }
      |  usedNonces.set(nonce, now + MAX_CLOCK_SKEW_MS);
      |
      |  if (op === 'verify') {
      |    const adminDigest = String(body.adminDigest || '');
      |    const reqPassDigest = String(body.requestPassDigest || '');
      |    const expectedCanon = 'V5_VERIFY|' + ts + '|' + nonce + '|' + adminDigest + '|' + reqPassDigest;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, error: 'HMAC verification failed' });
      |    }
      |    if (!safeEqual(adminDigest, sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret))) {
      |      return res.status(403).json({ ok: false, error: 'Admin secret mismatch' });
      |    }
      |    const reqPassMatched = safeEqual(reqPassDigest, sha256Hex('ARIYAN_V5_REQ|' + requestPass));
      |    const serverTs = Date.now();
      |    const masterReady = masterKey.length >= 16;
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_VERIFY_RESP|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + masterReady + '|' + reqPassMatched,
      |    );
      |    return res.status(200).json({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      masterKeyReady: masterReady,
      |      requestPassMatched: reqPassMatched,
      |      configSource,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'admin-login') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 120);
      |    const emailIn = String(body.email || '').trim().toLowerCase();
      |    const passIn = String(body.password || '');
      |    const passDigest = sha256Hex(passIn);
      |    const expectedCanon = 'V5_ADM_LOGIN|' + ts + '|' + nonce + '|' + deviceId + '|' + emailIn + '|' + passDigest;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    const lockEntry = memStore.lockouts[deviceId] || lockoutRegistry.get(deviceId) || null;
      |    if (lockEntry && lockEntry.locked) {
      |      return res.status(403).json({
      |        ok: false,
      |        locked: true,
      |        failedAttempts: Number(lockEntry.failedAttempts || 5),
      |        code: 'DEVICE_LOCKED',
      |        error: lockEntry.reason || 'Device permanently locked from Admin login.',
      |      });
      |    }
      |    async function bumpLock(reason) {
      |      const cur = memStore.lockouts[deviceId] || lockoutRegistry.get(deviceId) || { failedAttempts: 0, locked: false, lockedAt: 0 };
      |      const nextAttempts = Math.min(Number(cur.failedAttempts || 0) + 1, 50);
      |      const nextLocked = Boolean(cur.locked || nextAttempts >= 5);
      |      const nowMs = Date.now();
      |      const rec = {
      |        deviceId,
      |        deviceName,
      |        failedAttempts: nextAttempts,
      |        locked: nextLocked,
      |        reason: nextLocked ? ('Permanently blocked after ' + nextAttempts + ' failed attempts') : reason,
      |        lastAttemptAt: nowMs,
      |        lockedAt: nextLocked ? (cur.lockedAt || nowMs) : 0,
      |        updatedAt: nowMs,
      |      };
      |      memStore.lockouts[deviceId] = rec;
      |      lockoutRegistry.set(deviceId, rec);
      |      await saveStore();
      |      return rec;
      |    }
      |    if (!adminEmail || emailIn !== adminEmail) {
      |      const rec = await bumpLock('Unauthorized Admin email attempt');
      |      return res.status(403).json({
      |        ok: false,
      |        code: rec.locked ? 'DEVICE_LOCKED' : 'NOT_ADMIN_EMAIL',
      |        locked: rec.locked,
      |        failedAttempts: rec.failedAttempts,
      |        error: rec.reason,
      |      });
      |    }
      |    if (passIn.length < 6) {
      |      return res.status(400).json({ ok: false, code: 'WEAK_PASSWORD', error: 'Password must be at least 6 characters.' });
      |    }
      |    ensureDefaultAdminAuth(cfg);
      |    if (!memStore.adminAuth || !memStore.adminAuth.passwordHash) {
      |      return res.status(503).json({ ok: false, code: 'PASS_NOT_CONFIGURED', error: 'Admin password hash not configured on server.' });
      |    }
      |    const candidate = hashPasswordWithSalt(passIn, memStore.adminAuth.passwordSalt);
      |    if (!safeEqual(candidate, memStore.adminAuth.passwordHash)) {
      |      const rec = await bumpLock('Wrong Admin password');
      |      return res.status(403).json({
      |        ok: false,
      |        code: rec.locked ? 'DEVICE_LOCKED' : 'WRONG_PASSWORD',
      |        locked: rec.locked,
      |        failedAttempts: rec.failedAttempts,
      |        error: rec.reason,
      |      });
      |    }
      |    const pVer = Number(memStore.adminAuth.passwordVersion || 1);
      |    const sessionToken = issueAdminSessionToken(cfg, emailIn, pVer);
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_ADM_LOGIN_RESP|' + serverTs + '|' + nonce + '|' + emailIn + '|' + pVer);
      |    return res.status(200).json({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      adminEmail: emailIn,
      |      passwordVersion: pVer,
      |      sessionToken,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'admin-verify-session') {
      |    const tok = String(body.sessionToken || '').trim();
      |    const expectedCanon = 'V5_ADM_CHK|' + ts + '|' + nonce + '|' + sha256Hex(tok);
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    const parsed = verifyAdminSessionToken(cfg, tok);
      |    if (!parsed) {
      |      return res.status(401).json({ ok: false, valid: false, code: 'INVALID_SESSION', error: 'Admin session expired or password changed.' });
      |    }
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_ADM_CHK_RESP|' + serverTs + '|' + nonce + '|true|' + parsed.ver);
      |    return res.status(200).json({
      |      ok: true,
      |      valid: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      adminEmail: parsed.email,
      |      passwordVersion: parsed.ver,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'admin-change-password') {
      |    const tok = String(body.sessionToken || '').trim();
      |    const curPass = String(body.currentPassword || '');
      |    const newPass = String(body.newPassword || '');
      |    const expectedCanon = 'V5_ADM_PWD|' + ts + '|' + nonce + '|' + sha256Hex(tok) + '|' + sha256Hex(newPass);
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    const parsed = verifyAdminSessionToken(cfg, tok);
      |    if (!parsed) {
      |      return res.status(401).json({ ok: false, code: 'INVALID_SESSION', error: 'Valid admin session required.' });
      |    }
      |    if (newPass.length < 6) {
      |      return res.status(400).json({ ok: false, code: 'WEAK_PASSWORD', error: 'New password must be at least 6 characters.' });
      |    }
      |    ensureDefaultAdminAuth(cfg);
      |    if (memStore.adminAuth && memStore.adminAuth.passwordHash) {
      |      const chk = hashPasswordWithSalt(curPass, memStore.adminAuth.passwordSalt);
      |      if (!safeEqual(chk, memStore.adminAuth.passwordHash)) {
      |        return res.status(403).json({ ok: false, code: 'WRONG_PASSWORD', error: 'Current password is incorrect.' });
      |      }
      |    }
      |    const salt = crypto.randomBytes(16).toString('hex');
      |    const nextVer = Number((memStore.adminAuth && memStore.adminAuth.passwordVersion) || 1) + 1;
      |    memStore.adminAuth = {
      |      adminEmail: parsed.email || adminEmail,
      |      passwordSalt: salt,
      |      passwordHash: hashPasswordWithSalt(newPass, salt),
      |      passwordVersion: nextVer,
      |      updatedAt: Date.now(),
      |    };
      |    await saveStore();
      |    const nextTok = issueAdminSessionToken(cfg, memStore.adminAuth.adminEmail, nextVer);
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_ADM_PWD_RESP|' + serverTs + '|' + nonce + '|' + nextVer);
      |    return res.status(200).json({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      adminEmail: memStore.adminAuth.adminEmail,
      |      passwordVersion: nextVer,
      |      sessionToken: nextTok,
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'redeem-vip-key') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 120);
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase();
      |    const isAdminFlag = Boolean(body.isAdmin && isAdminAuthorized(cfg, body));
      |    if (!deviceId || !vipKeyId) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Device ID and VIP Key required' });
      |    }
      |    const expectedCanon = 'V5_VIP_REDEEM|' + ts + '|' + nonce + '|' + deviceId + '|' + vipKeyId + '|' + apkCertSha256 + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const activeBan = resolveDeviceBlockStatus(deviceId);
      |    if (activeBan && !isAdminFlag) {
      |      return res.status(403).json({ ok: false, blocked: true, code: 'DEVICE_BLOCKED', error: activeBan.reason || 'Device blocked by Admin.' });
      |    }
      |    const k = memStore.vipKeys[vipKeyId];
      |    if (!k) {
      |      return res.status(404).json({ ok: false, code: 'KEY_NOT_FOUND', error: 'Wrong Key! Invalid VIP key.' });
      |    }
      |    if (!k.active || k.deleted) {
      |      return res.status(403).json({ ok: false, code: 'KEY_DISABLED', error: 'This VIP key has been disabled by Admin.' });
      |    }
      |    const rawHrs = Number(k.durationHours || 0);
      |    const rawDays = Number(k.durationDays || 0);
      |    if ((rawHrs > 720 || rawDays > 30) && !isAdminFlag) {
      |      return res.status(403).json({ ok: false, blocked: true, code: 'VIP_LIMIT_EXCEEDED', error: 'Tampered VIP key exceeds 30-day (720h) limit.' });
      |    }
      |    const durationHours = rawHrs > 0 ? Math.min(Math.max(rawHrs, 1), 720) : (Math.min(Math.max(rawDays || 1, 1), 30) * 24);
      |    k.redemptions = (k.redemptions && typeof k.redemptions === 'object') ? k.redemptions : {};
      |    const nowMs = Date.now();
      |    let redeemedAtMs = 0;
      |    if (k.redemptions[deviceId]) {
      |      redeemedAtMs = Number(k.redemptions[deviceId].redeemedAt || nowMs);
      |    } else {
      |      if (memStore.globalConfig && memStore.globalConfig.blockNewRedemptions && !isAdminFlag) {
      |        return res.status(403).json({ ok: false, code: 'KEY_DISABLED', error: 'New VIP key activations are temporarily paused by Admin.' });
      |      }
      |      const curUsed = Number(k.usedCount || 0);
      |      const maxU = Math.max(Number(k.maxUsers || 1), 1);
      |      if (curUsed >= maxU) {
      |        return res.status(403).json({ ok: false, code: 'KEY_LIMIT_REACHED', error: 'This VIP key has reached its maximum limit (' + maxU + ' devices).' });
      |      }
      |      redeemedAtMs = nowMs;
      |      k.redemptions[deviceId] = { deviceId, deviceName, redeemedAt: nowMs, updatedAt: nowMs };
      |      k.usedCount = curUsed + 1;
      |      k.used = k.usedCount >= maxU;
      |      k.usedByDeviceId = deviceId;
      |      k.usedByDeviceName = deviceName;
      |      k.redeemedAt = nowMs;
      |      k.updatedAt = nowMs;
      |    }
      |    const anchorStart = Number(k.createdAt || 0) > 0 ? Number(k.createdAt) : redeemedAtMs;
      |    const expiresAtMs = anchorStart + durationHours * 3600_000;
      |    if (nowMs >= expiresAtMs) {
      |      return res.status(403).json({ ok: false, code: 'KEY_EXPIRED', error: 'This VIP key has expired.' });
      |    }
      |    if (memStore.users[deviceId]) {
      |      memStore.users[deviceId].vipActive = true;
      |      memStore.users[deviceId].vipKeyId = vipKeyId;
      |      memStore.users[deviceId].lastSeen = nowMs;
      |    }
      |    await saveStore();
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_VIP_REDEEM_RESP|' + serverTs + '|' + nonce + '|' + deviceId + '|' + vipKeyId + '|' + expiresAtMs);
      |    return res.status(200).json({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      keyId: vipKeyId,
      |      redeemedAtMs,
      |      expiresAtMs,
      |      durationHours,
      |      vipVaultVersion: Number((memStore.vault && memStore.vault.vipVaultVersion) || 0),
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'verify-vip-key') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const expectedCanon = 'V5_VIP_CHK|' + ts + '|' + nonce + '|' + deviceId + '|' + vipKeyId + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const resVip = validateVipAccessForDevice(deviceId, vipKeyId);
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_VIP_CHK_RESP|' + serverTs + '|' + nonce + '|' + deviceId + '|' + vipKeyId + '|' + Boolean(resVip.valid));
      |    return res.status(200).json({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      valid: Boolean(resVip.valid),
      |      blocked: Boolean(resVip.blocked),
      |      code: resVip.code,
      |      error: resVip.error || '',
      |      durationHours: Number(resVip.durationHours || 0),
      |      redeemedAtMs: Number(resVip.redeemedMs || 0),
      |      expiresAtMs: Number(resVip.expiresAtMs || 0),
      |      sig: respSig,
      |    });
      |  }
      |
      |  if (op === 'push-config') {
      |    const adminDigest = String(body.adminDigest || '').trim();
      |    const expectedCanon = 'V5_PUSH_CFG|' + ts + '|' + nonce + '|' + adminDigest;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, error: 'HMAC verification failed' });
      |    }
      |    if (!safeEqual(adminDigest, sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret))) {
      |      return res.status(403).json({ ok: false, error: 'Admin secret mismatch' });
      |    }
      |    const incomingCfg = (body.config && typeof body.config === 'object') ? body.config : {};
      |    memStore.globalConfig = sanitizeConfigObject(incomingCfg);
      |    if (body.post && typeof body.post === 'object') {
      |      memStore.freePost = {
      |        enabled: Boolean(body.post.enabled),
      |        title: String(body.post.title || 'vip key free').trim().slice(0, 100),
      |        content: String(body.post.content || '').trim().slice(0, 1000),
      |        linkUrl: String(body.post.linkUrl || '').trim().slice(0, 500),
      |        updatedAt: Date.now(),
      |      };
      |    }
      |    await saveStore();
      |    return res.status(200).json({ ok: true, gatewayRev: GATEWAY_REV, nonce, serverTs: Date.now() });
      |  }
      |
      |  if (op === 'seal-vault') {
      |    const vaultVersion = Number(body.vaultVersion || Date.now());
      |    const adminDigest = String(body.adminDigest || '');
      |    const expectedCanon = 'V5_SEAL|' + ts + '|' + nonce + '|' + adminDigest + '|' + vaultVersion;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, error: 'HMAC verification failed' });
      |    }
      |    if (!safeEqual(adminDigest, sha256Hex('ARIYAN_V5_ADMIN|' + adminSecret))) {
      |      return res.status(403).json({ ok: false, error: 'Admin secret mismatch' });
      |    }
      |    let payload;
      |    try {
      |      const tKey = sha256Buf('ARIYAN_V5_SEAL_REQ|' + hmacSecret + '|' + adminSecret + '|' + nonce + '|' + ts);
      |      payload = JSON.parse(aesGcmDecrypt(tKey, body.iv, body.ct, body.tag, nonce + '|' + ts + '|SEAL'));
      |    } catch {
      |      return res.status(400).json({ ok: false, error: 'Unable to decrypt admin payload' });
      |    }
      |    const sealedVaultBlob = sealWithMaster(masterKey, {
      |      freePass: String(payload.freePass || ''),
      |      vipPass: String(payload.vipPass || ''),
      |      vaultVersion,
      |    });
      |    const nextFree = Math.max(Number(memStore.vault.freeVaultVersion || 0), 0) + 1;
      |    memStore.vault = { sealedVaultBlob, vaultVersion, freeVaultVersion: nextFree, vipVaultVersion: vaultVersion };
      |    memStore.globalConfig.freeVaultVersion = nextFree;
      |    memStore.globalConfig.vipVaultVersion = vaultVersion;
      |    await saveStore();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_SEAL_RESP|' + nonce + '|' + vaultVersion + '|' + sha256Hex(sealedVaultBlob));
      |    return res.status(200).json({ ok: true, nonce, vaultVersion, sealedVaultBlob, sig: respSig });
      |  }
      |
      |  if (op === 'unlock') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const mode = String(body.mode || 'FREE').trim().toUpperCase();
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase();
      |    if (!deviceId || (mode !== 'FREE' && mode !== 'VIP')) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Invalid unlock parameters' });
      |    }
      |    const expectedCanon = 'V5_UNLOCK|' + ts + '|' + nonce + '|' + deviceId + '|' + mode + '|' + vipKeyId + '|' + apkCertSha256 + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const allowedCerts = allowedCertsRaw.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      |    if (allowedCerts.length > 0 && (!apkCertSha256 || !allowedCerts.includes(apkCertSha256))) {
      |      return res.status(403).json({ ok: false, code: 'CERT_REJECTED', error: 'Re-signed APK rejected by server' });
      |    }
      |    const activeBan = resolveDeviceBlockStatus(deviceId);
      |    if (activeBan) {
      |      return res.status(403).json({ ok: false, blocked: true, source: activeBan.source || 'ADMIN', code: 'DEVICE_BLOCKED', error: activeBan.reason || 'Device permanently blocked by Admin.' });
      |    }
      |    if (mode === 'VIP') {
      |      const vCheck = validateVipAccessForDevice(deviceId, vipKeyId);
      |      if (!vCheck.valid) {
      |        return res.status(403).json({ ok: false, blocked: Boolean(vCheck.blocked), code: vCheck.code, error: vCheck.error });
      |      }
      |    }
      |    const sealedBlob = String((memStore.vault && memStore.vault.sealedVaultBlob) || body.sealedVaultBlob || '').trim();
      |    if (!sealedBlob) {
      |      return res.status(503).json({ ok: false, code: 'VAULT_EMPTY', error: 'Vault secrets not sealed on server yet' });
      |    }
      |    let unsealed;
      |    try {
      |      unsealed = unsealWithMaster(masterKey, sealedBlob);
      |    } catch {
      |      return res.status(500).json({ ok: false, code: 'MASTER_UNSEAL_FAIL', error: 'Master key mismatch on vault' });
      |    }
      |    const selectedPass = mode === 'VIP' ? String(unsealed.vipPass || '') : String(unsealed.freePass || '');
      |    if (!selectedPass) {
      |      return res.status(404).json({ ok: false, code: 'SECRET_MISSING', error: 'Requested archive secret is empty' });
      |    }
      |    const ephKey = sha256Buf('ARIYAN_V5_RESP|' + hmacSecret + '|' + nonce + '|' + ts + '|' + deviceId);
      |    const env = aesGcmEncrypt(ephKey, selectedPass, nonce + '|' + ts + '|' + deviceId + '|' + mode);
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_UNLOCK_RESP|' + serverTs + '|' + nonce + '|' + deviceId + '|' + mode + '|' + env.iv + '|' + env.ct + '|' + env.tag);
      |    return res.status(200).json({ ok: true, nonce, serverTs, mode, iv: env.iv, ct: env.ct, tag: env.tag, sig: respSig });
      |  }
      |
      |  if (op === 'report-crack') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 64);
      |    const reason = String(body.reason || 'Tamper / crack attempt detected').trim().slice(0, 200);
      |    const appVersion = String(body.appVersion || '5.0').trim().slice(0, 24);
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase().slice(0, 64);
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    if (!deviceId) return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Device ID required' });
      |    const expectedCanon = 'V5_CRACK_REPORT|' + ts + '|' + nonce + '|' + deviceId + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const alertId = crypto.randomBytes(16).toString('hex');
      |    const nowMs = Date.now();
      |    const banRec = { deviceId, deviceName, blocked: true, reason, source: 'TAMPER_SHIELD', apkCertSha256, appVersion, blockedAt: nowMs, updatedAt: nowMs };
      |    memStore.blockedDevices[deviceId] = banRec;
      |    blockedRegistry.set(deviceId, banRec);
      |    const alertRec = { alertId, deviceId, deviceName, reason, appVersion, apkCertSha256, source: 'TAMPER_SHIELD', read: false, createdAt: nowMs, updatedAt: nowMs };
      |    memStore.tamperAlerts[alertId] = alertRec;
      |    crackRegistry.unshift(Object.assign({}, alertRec, { ts: nowMs }));
      |    if (crackRegistry.length > 100) crackRegistry.length = 100;
      |    await saveStore();
      |    return res.status(200).json({ ok: true, blocked: true, alertId });
      |  }
      |
      |  if (op === 'checkin') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 120);
      |    const appVersion = String(body.appVersion || '5.0').trim().slice(0, 24);
      |    const vipActive = Boolean(body.vipActive);
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase();
      |    if (!/^[a-f0-9]{64}$/.test(deviceId)) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Valid 64-hex Device ID required' });
      |    }
      |    const vipFlag = vipActive ? '1' : '0';
      |    const expectedCanon = 'V5_CHECKIN|' + ts + '|' + nonce + '|' + deviceId + '|' + vipFlag + '|' + apkCertSha256 + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const allowedCerts = allowedCertsRaw.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      |    if (allowedCerts.length > 0 && (!apkCertSha256 || !allowedCerts.includes(apkCertSha256))) {
      |      return res.status(403).json({ ok: false, blocked: true, code: 'CERT_REJECTED', error: 'Modified APK certificate rejected' });
      |    }
      |    const activeBan = resolveDeviceBlockStatus(deviceId);
      |    if (activeBan) {
      |      return res.status(403).json({ ok: false, blocked: true, source: activeBan.source || 'ADMIN', code: 'DEVICE_BLOCKED', error: activeBan.reason || 'Device permanently blocked by Admin.' });
      |    }
      |    let vipValid = true;
      |    let vipCode = 'OK';
      |    let vipError = '';
      |    if (vipActive) {
      |      const vipCheck = validateVipAccessForDevice(deviceId, vipKeyId);
      |      if (!vipCheck.valid) {
      |        if (vipCheck.blocked) {
      |          return res.status(403).json({ ok: false, blocked: true, code: vipCheck.code, error: vipCheck.error });
      |        }
      |        vipValid = false;
      |        vipCode = vipCheck.code;
      |        vipError = vipCheck.error;
      |      }
      |    }
      |    const effectiveVip = Boolean(vipActive && vipValid);
      |    const prevUser = memStore.users[deviceId] || deviceRegistry.get(deviceId);
      |    const nowCheckin = Date.now();
      |    const uRec = {
      |      deviceId,
      |      deviceName,
      |      appVersion,
      |      vipActive: effectiveVip,
      |      vipKeyId: effectiveVip ? vipKeyId : '',
      |      firstSeen: prevUser ? prevUser.firstSeen : nowCheckin,
      |      lastSeen: nowCheckin,
      |      lastAction: 'CHECKIN',
      |    };
      |    memStore.users[deviceId] = uRec;
      |    deviceRegistry.set(deviceId, uRec);
      |    await saveStore();
      |    const serverTs = Date.now();
      |    const activeNotif = resolveActiveRemoteNotif();
      |    const notifBundle = signNotifBundle(hmacSecret, nonce, activeNotif);
      |    const syncBundle = resolveAppSyncBundle(hmacSecret, nonce, serverTs);
      |    const blocked = false;
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_CHECKIN_RESP|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + deviceId + '|' + blocked + '|' + vipValid + '|' + vipCode,
      |    );
      |    return res.status(200).json(Object.assign({
      |      ok: true,
      |      blocked,
      |      vipValid,
      |      vipCode,
      |      vipError,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      activeUsersCount: Object.keys(memStore.users).length,
      |      sig: respSig,
      |    }, notifBundle, syncBundle));
      |  }
      |
      |  if (op === 'verify-run') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 120);
      |    const appVersion = String(body.appVersion || '5.0').trim().slice(0, 24);
      |    const mode = String(body.mode || 'FREE').trim().toUpperCase();
      |    const vipKeyId = String(body.vipKeyId || '').trim();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    const apkCertSha256 = String(body.apkCertSha256 || '').trim().toLowerCase();
      |    if (!deviceId || (mode !== 'FREE' && mode !== 'VIP')) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Invalid verification parameters' });
      |    }
      |    const expectedCanon = 'V5_RUN_GATE|' + ts + '|' + nonce + '|' + deviceId + '|' + mode + '|' + vipKeyId + '|' + apkCertSha256 + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const allowedCerts = allowedCertsRaw.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
      |    if (allowedCerts.length > 0 && (!apkCertSha256 || !allowedCerts.includes(apkCertSha256))) {
      |      return res.status(403).json({ ok: false, blocked: true, code: 'CERT_REJECTED', error: 'Modified APK certificate rejected' });
      |    }
      |    const activeBan = resolveDeviceBlockStatus(deviceId);
      |    if (activeBan) {
      |      return res.status(403).json({ ok: false, blocked: true, source: activeBan.source || 'ADMIN', code: 'DEVICE_BLOCKED', error: activeBan.reason || 'Device permanently blocked by Admin.' });
      |    }
      |    if (mode === 'VIP') {
      |      const vCheck = validateVipAccessForDevice(deviceId, vipKeyId);
      |      if (!vCheck.valid) {
      |        return res.status(403).json({ ok: false, blocked: Boolean(vCheck.blocked), code: vCheck.code, error: vCheck.error });
      |      }
      |    }
      |    const prevUser = memStore.users[deviceId] || deviceRegistry.get(deviceId);
      |    const nowVerify = Date.now();
      |    const uRec = {
      |      deviceId,
      |      deviceName,
      |      appVersion,
      |      vipActive: mode === 'VIP',
      |      vipKeyId,
      |      firstSeen: prevUser ? prevUser.firstSeen : nowVerify,
      |      lastSeen: nowVerify,
      |      lastAction: 'VERIFY_RUN',
      |    };
      |    memStore.users[deviceId] = uRec;
      |    deviceRegistry.set(deviceId, uRec);
      |    await saveStore();
      |    const serverTs = Date.now();
      |    const activeNotif = resolveActiveRemoteNotif();
      |    const notifBundle = signNotifBundle(hmacSecret, nonce, activeNotif);
      |    const syncBundle = resolveAppSyncBundle(hmacSecret, nonce, serverTs);
      |    const allowed = true;
      |    const blocked = false;
      |    const respSig = hmacSha256Hex(
      |      hmacSecret,
      |      'V5_RUN_GATE_RESP|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + deviceId + '|' + allowed + '|' + blocked,
      |    );
      |    return res.status(200).json(Object.assign({
      |      ok: true,
      |      gatewayRev: GATEWAY_REV,
      |      nonce,
      |      serverTs,
      |      allowed,
      |      blocked,
      |      activeUsersCount: Object.keys(memStore.users).length,
      |      blockedCount: Object.keys(memStore.blockedDevices).length,
      |      crackAttemptsCount: crackRegistry.length,
      |      sig: respSig,
      |    }, notifBundle, syncBundle));
      |  }
      |
      |  if (op === 'check-lockout') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    if (!/^[a-f0-9]{64}$/.test(deviceId)) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Valid 64-hex Device ID required' });
      |    }
      |    const expectedCanon = 'V5_LOCKOUT_CHK|' + ts + '|' + nonce + '|' + deviceId + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const entry = memStore.lockouts[deviceId] || lockoutRegistry.get(deviceId) || null;
      |    const failedAttempts = Number((entry && entry.failedAttempts) || 0);
      |    const locked = Boolean((entry && entry.locked) || failedAttempts >= 5);
      |    const reason = String((entry && entry.reason) || '');
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_LOCKOUT_RESP|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + deviceId + '|' + failedAttempts + '|' + locked);
      |    return res.status(200).json({ ok: true, gatewayRev: GATEWAY_REV, nonce, serverTs, failedAttempts, locked, reason, sig: respSig });
      |  }
      |
      |  if (op === 'report-lockout') {
      |    const deviceId = String(body.deviceId || '').trim().toLowerCase();
      |    const deviceName = String(body.deviceName || 'Android Device').trim().slice(0, 120) || 'Android Device';
      |    const rawReason = String(body.reason || 'Invalid Admin login attempt').trim().slice(0, 200);
      |    const clientReqPass = String(body.requestPass || '').trim();
      |    if (!/^[a-f0-9]{64}$/.test(deviceId)) {
      |      return res.status(400).json({ ok: false, code: 'BAD_ARGS', error: 'Valid 64-hex Device ID required' });
      |    }
      |    const expectedCanon = 'V5_LOCKOUT_RPT|' + ts + '|' + nonce + '|' + deviceId + '|' + clientReqPass;
      |    if (!safeEqual(sig, hmacSha256Hex(hmacSecret, expectedCanon))) {
      |      return res.status(401).json({ ok: false, code: 'BAD_SIG', error: 'Invalid HMAC signature' });
      |    }
      |    if (!safeEqual(clientReqPass, requestPass)) {
      |      return res.status(403).json({ ok: false, code: 'BAD_REQ_PASS', error: 'Invalid Request Gate password' });
      |    }
      |    const prev = memStore.lockouts[deviceId] || lockoutRegistry.get(deviceId) || null;
      |    const nextAttempts = Math.min(Number((prev && prev.failedAttempts) || 0) + 1, 50);
      |    const locked = Boolean((prev && prev.locked) || nextAttempts >= 5);
      |    const reason = locked ? ('Permanently blocked after ' + nextAttempts + ' failed attempts') : rawReason;
      |    const nowMs = Date.now();
      |    const rec = {
      |      deviceId,
      |      deviceName,
      |      failedAttempts: nextAttempts,
      |      locked,
      |      reason,
      |      lastAttemptAt: nowMs,
      |      lockedAt: locked ? ((prev && prev.lockedAt) || nowMs) : 0,
      |      updatedAt: nowMs,
      |    };
      |    memStore.lockouts[deviceId] = rec;
      |    lockoutRegistry.set(deviceId, rec);
      |    await saveStore();
      |    const serverTs = Date.now();
      |    const respSig = hmacSha256Hex(hmacSecret, 'V5_LOCKOUT_RESP|' + GATEWAY_REV + '|' + serverTs + '|' + nonce + '|' + deviceId + '|' + nextAttempts + '|' + locked);
      |    return res.status(200).json({ ok: true, gatewayRev: GATEWAY_REV, nonce, serverTs, failedAttempts: nextAttempts, locked, reason, sig: respSig });
      |  }
      |
      |  return res.status(400).json({ ok: false, error: 'Unknown operation' });
      |};
    """.trimMargin() + "\n"
  }
}
