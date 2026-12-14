package com.example.network

import java.net.URI

enum class NetworkRouteMode(
  val wireValue: String,
  val label: String,
  val shortTag: String,
) {
  DEVICE_BD_IP(
    wireValue = "DEVICE_BD_IP",
    label = "BD & India Phone IP Direct",
    shortTag = "BD/IN",
  ),
  CUSTOM_PROXY(
    wireValue = "CUSTOM_PROXY",
    label = "SOCKS5 & HTTP Proxy",
    shortTag = "PROXY",
  ),
  DIRECT_ASIA(
    wireValue = "DIRECT_ASIA",
    label = "Full-Speed Phone Direct",
    shortTag = "DIRECT",
  ),
  ;

  companion object {
    fun fromWire(value: String?): NetworkRouteMode {
      val clean = value?.trim()?.uppercase().orEmpty()
      return entries.firstOrNull { it.wireValue == clean } ?: DIRECT_ASIA
    }
  }
}

data class NetworkRouteSettings(
  val mode: NetworkRouteMode = NetworkRouteMode.DIRECT_ASIA,
  val customProxyUrl: String = "",
)

object NetworkRouteParser {

  private val DISALLOWED_HOST_IPV4 = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$""")

  private fun isPrivateOrLoopbackHost(host: String): Boolean {
    val clean = host.removePrefix("[").removeSuffix("]").trim().lowercase()
    if (
      clean.isEmpty() ||
      clean == "localhost" ||
      clean.endsWith(".local") ||
      clean.endsWith(".internal") ||
      clean.endsWith(".localhost") ||
      clean == "::1" ||
      clean.startsWith("fe80:") ||
      clean.startsWith("fc") ||
      clean.startsWith("fd")
    ) {
      return true
    }
    val ipv4 = DISALLOWED_HOST_IPV4.matchEntire(clean) ?: return false
    val a = ipv4.groupValues[1].toIntOrNull() ?: return true
    val b = ipv4.groupValues[2].toIntOrNull() ?: return true
    if (a == 0 || a == 10 || a == 127) return true
    if (a == 169 && b == 254) return true
    if (a == 172 && b in 16..31) return true
    if (a == 192 && b == 168) return true
    return false
  }

  /**
   * Normalizes user-provided proxy strings into standard URI form:
   * - `http://user:pass@host:port`
   * - `https://...`
   * - `socks5://user:pass@host:port` / `socks5h://...`
   * - `host:port:user:pass` -> `http://user:pass@host:port` (or `socks5h://...` if [defaultSocks5])
   * - `host:port` -> `http://host:port` (or `socks5h://host:port` if [defaultSocks5])
   */
  fun normalizeProxyUrl(rawInput: String, defaultSocks5: Boolean = false): String {
    val trimmed = rawInput.trim()
    if (trimmed.isEmpty()) return ""
    if (trimmed.any { it.isWhitespace() || it.code < 32 }) return ""

    val candidate = if ("://" in trimmed) {
      trimmed
    } else {
      val scheme = if (defaultSocks5) "socks5h" else "http"
      val parts = trimmed.split(':')
      when (parts.size) {
        2 -> {
          val host = parts[0].trim()
          val port = parts[1].trim().toIntOrNull() ?: return ""
          if (port !in 1..65535) return ""
          "$scheme://$host:$port"
        }
        4 -> {
          val host = parts[0].trim()
          val port = parts[1].trim().toIntOrNull() ?: return ""
          if (port !in 1..65535) return ""
          val user = parts[2].trim()
          val pass = parts[3].trim()
          if (user.isEmpty()) "$scheme://$host:$port" else "$scheme://$user:$pass@$host:$port"
        }
        else -> "$scheme://$trimmed"
      }
    }

    return try {
      val uri = URI(candidate)
      val scheme = uri.scheme?.lowercase().orEmpty()
      if (scheme !in setOf("http", "https", "socks5", "socks5h", "socks4")) return ""
      val host = uri.host?.trim().orEmpty()
      if (host.isEmpty() || isPrivateOrLoopbackHost(host)) return ""
      val port = uri.port
      if (port !in 1..65535) return ""
      val auth = uri.rawUserInfo?.takeIf { it.isNotBlank() }?.let { "$it@" }.orEmpty()
      val effectiveScheme = if (scheme == "socks5") "socks5h" else scheme
      "$effectiveScheme://$auth$host:$port"
    } catch (_: Throwable) {
      ""
    }
  }

  fun maskProxyForUi(proxyUrl: String): String {
    val norm = normalizeProxyUrl(proxyUrl)
    if (norm.isBlank()) return ""
    return try {
      val uri = URI(norm)
      val scheme = uri.scheme ?: "http"
      val host = uri.host ?: return ""
      val port = uri.port
      val user = uri.userInfo?.substringBefore(':')?.takeIf { it.isNotBlank() }
      if (user != null) {
        "$scheme://$user:****@$host:$port"
      } else {
        "$scheme://$host:$port"
      }
    } catch (_: Throwable) {
      ""
    }
  }
}
