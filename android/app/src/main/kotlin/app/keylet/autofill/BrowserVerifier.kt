package app.keylet.autofill

import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest

/**
 * Decides whether a package is a privileged browser from the bundled snapshot of Google's list (package name plus
 * signing-certificate SHA-256). Only then may a `webDomain` it reports count as a web origin (ADR 0004 section 8).
 *
 * [signersOf] returns the SHA-256 of the package's current signing certificates, or null if it isn't installed.
 * The certificate history is not consulted: a current signer must match, so an old leaked key proves nothing.
 */
class BrowserVerifier(
    private val allowed: Map<String, Set<String>>,
    private val signersOf: (String) -> Set<String>?,
) {
    fun isVerifiedBrowser(packageName: String): Boolean {
        val wanted = allowed[packageName] ?: return false
        val actual = signersOf(packageName) ?: return false
        return actual.any { normalize(it) in wanted }
    }

    /** True if the package is in the allowlist, whether or not its signature verifies. */
    fun isListed(packageName: String): Boolean = packageName in allowed

    companion object {
        /** Upper-case hex, no separators. */
        fun normalize(fingerprint: String): String = fingerprint.filter { it != ':' && !it.isWhitespace() }.uppercase()

        /** Parses Google's `{"apps":[{"type":"android","info":{"package_name":..,"signatures":[{"cert_fingerprint_sha256":..}]}}]}`. */
        fun parse(json: String): Map<String, Set<String>> {
            val out = HashMap<String, MutableSet<String>>()
            val root = MiniJson.parse(json) as? Map<*, *> ?: return out
            val apps = root["apps"] as? List<*> ?: return out
            for (app in apps) {
                val entry = app as? Map<*, *> ?: continue
                if (entry["type"] != "android") continue
                val info = entry["info"] as? Map<*, *> ?: continue
                val pkg = info["package_name"] as? String ?: continue
                val sigs = info["signatures"] as? List<*> ?: continue
                for (sig in sigs) {
                    val sigMap = sig as? Map<*, *> ?: continue
                    // Only release signatures count; debug or userdebug keys are never trusted.
                    if (sigMap["build"] != "release") continue
                    val fp = sigMap["cert_fingerprint_sha256"] as? String ?: continue
                    out.getOrPut(pkg) { HashSet() }.add(normalize(fp))
                }
            }
            return out
        }

        fun create(context: Context, json: String): BrowserVerifier {
            val pm = context.packageManager
            return BrowserVerifier(parse(json)) { pkg -> currentSigners(pm, pkg) }
        }

        @Suppress("DEPRECATION")
        private fun currentSigners(pm: PackageManager, pkg: String): Set<String>? = try {
            val info = if (android.os.Build.VERSION.SDK_INT >= 33) {
                pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
            } else {
                pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            val signing = info.signingInfo
            val certs = when {
                signing == null -> null
                signing.hasMultipleSigners() -> signing.apkContentsSigners
                else -> signing.signingCertificateHistory?.lastOrNull()?.let { arrayOf(it) } ?: signing.apkContentsSigners
            }
            certs?.mapTo(HashSet()) { sha256Hex(it.toByteArray()) }
        } catch (e: PackageManager.NameNotFoundException) {
            null
        } catch (e: RuntimeException) {
            null
        }

        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02X".format(it) }
    }
}

/** A small strict JSON reader (objects, arrays, strings, numbers, true/false/null), so the allowlist parses on the JVM too. */
internal object MiniJson {
    fun parse(text: String): Any? {
        val p = Parser(text)
        return try {
            p.skip()
            val v = p.value()
            p.skip()
            if (p.i == text.length) v else null
        } catch (e: IllegalStateException) {
            null
        }
    }

    private class Parser(val s: String) {
        var i = 0

        fun skip() { while (i < s.length && s[i].isWhitespace()) i++ }

        fun value(): Any? {
            skip()
            check(i < s.length)
            return when (val c = s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> if (c == '-' || c.isDigit()) num() else error("bad json")
            }
        }

        fun lit(word: String, v: Any?): Any? {
            check(s.startsWith(word, i)); i += word.length; return v
        }

        fun num(): Any {
            val st = i
            while (i < s.length && (s[i].isDigit() || s[i] in "+-.eE")) i++
            return s.substring(st, i).toDoubleOrNull() ?: error("bad number")
        }

        fun str(): String {
            check(s[i] == '"'); i++
            val sb = StringBuilder()
            while (true) {
                check(i < s.length)
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        check(i < s.length)
                        when (val e = s[i++]) {
                            '"', '\\', '/' -> sb.append(e)
                            'b' -> sb.append('\b'); 'f' -> sb.append('\u000C'); 'n' -> sb.append('\n')
                            'r' -> sb.append('\r'); 't' -> sb.append('\t')
                            'u' -> { check(i + 4 <= s.length); sb.append(s.substring(i, i + 4).toInt(16).toChar()); i += 4 }
                            else -> error("bad escape")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }

        fun arr(): List<Any?> {
            i++
            val out = ArrayList<Any?>()
            skip()
            if (i < s.length && s[i] == ']') { i++; return out }
            while (true) {
                out.add(value()); skip()
                check(i < s.length)
                when (s[i++]) { ',' -> continue; ']' -> return out; else -> error("bad array") }
            }
        }

        fun obj(): Map<String, Any?> {
            i++
            val out = LinkedHashMap<String, Any?>()
            skip()
            if (i < s.length && s[i] == '}') { i++; return out }
            while (true) {
                skip()
                val k = str(); skip()
                check(i < s.length && s[i++] == ':')
                out[k] = value(); skip()
                check(i < s.length)
                when (s[i++]) { ',' -> continue; '}' -> return out; else -> error("bad object") }
            }
        }
    }
}
