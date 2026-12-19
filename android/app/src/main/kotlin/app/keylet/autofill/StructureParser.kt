package app.keylet.autofill

import android.text.InputType

/** One view in a screen's structure, reduced to what field detection needs. [I] is the autofill id type. */
interface FieldNode<I> {
    val id: I?
    val children: List<FieldNode<I>>
    val isText: Boolean
    val isVisible: Boolean
    val autofillHints: List<String>
    val inputType: Int
    /** Lower-cased attributes of an HTML input (`type`, `name`, `id`, `autocomplete`), empty for native views. */
    val htmlAttributes: Map<String, String>
    val isHtmlInput: Boolean
    val idEntry: String?
    val hint: String?
    val webDomain: String?
}

class ParsedFields<I>(val username: I?, val password: I, val webDomain: String?) {
    val ids: List<I> get() = listOfNotNull(username, password)
}

/** Finds the username and password fields of a screen; a screen with no password field is not a login (null). */
object StructureParser {
    private enum class Kind { Username, Password, None }

    fun <I> parse(roots: List<FieldNode<I>>): ParsedFields<I>? {
        class Found(val node: FieldNode<I>, val kind: Kind, val domain: String?)
        val fields = ArrayList<Found>()
        // A field's domain is its own webDomain or its nearest ancestor's, never one from elsewhere in the tree.
        fun walk(n: FieldNode<I>, inherited: String?) {
            val domain = n.webDomain?.trim()?.takeIf { it.isNotEmpty() } ?: inherited
            if (n.id != null && n.isText && n.isVisible) {
                val k = classify(n)
                if (k != Kind.None) fields.add(Found(n, k, domain))
            }
            n.children.forEach { walk(it, domain) }
        }
        roots.forEach { walk(it, null) }
        val pwIndex = fields.indexOfFirst { it.kind == Kind.Password }
        if (pwIndex < 0) return null
        val password = fields[pwIndex].node.id!!
        // The username is the closest username-like field before the password; failing that, the first one after.
        val username = fields.subList(0, pwIndex).lastOrNull { it.kind == Kind.Username }
            ?: fields.drop(pwIndex + 1).firstOrNull { it.kind == Kind.Username }
        val domain = fields[pwIndex].domain
        // Fields from two different origins on one screen: fill nothing.
        if (username != null && !username.domain.equals(domain, ignoreCase = true)) return null
        return ParsedFields(username?.node?.id, password, domain)
    }

    private fun <I> classify(n: FieldNode<I>): Kind {
        val hints = n.autofillHints.map { it.lowercase() }
        if (hints.any { it == "password" || it == "current-password" }) return Kind.Password
        if (hints.any { it == "newpassword" || it == "new-password" }) return Kind.None
        if (hints.any { it == "username" || it == "emailaddress" || it == "email" }) return Kind.Username

        if (n.isHtmlInput) {
            val a = n.htmlAttributes
            val ac = a["autocomplete"].orEmpty()
            when (a["type"].orEmpty()) {
                "password" -> return if (ac.contains("new-password")) Kind.None else Kind.Password
                "email" -> return Kind.Username
                "hidden", "submit", "button", "checkbox", "radio", "search", "number", "date" -> return Kind.None
            }
            if (ac == "username" || ac == "email") return Kind.Username
            if (ac.contains("new-password")) return Kind.None
        }

        val cls = n.inputType and InputType.TYPE_MASK_CLASS
        val variation = n.inputType and InputType.TYPE_MASK_VARIATION
        if (cls == InputType.TYPE_CLASS_TEXT) {
            when (variation) {
                InputType.TYPE_TEXT_VARIATION_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD -> return Kind.Password
                InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
                InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS -> return Kind.Username
            }
        } else if (cls == InputType.TYPE_CLASS_NUMBER && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD) {
            return Kind.Password
        }

        val text = listOfNotNull(n.idEntry, n.hint, n.htmlAttributes["name"], n.htmlAttributes["id"])
            .joinToString(" ").lowercase()
        if (text.isEmpty()) return Kind.None
        if ("pass" in text && "passport" !in text) return Kind.Password
        if (listOf("user", "email", "login", "mail").any { it in text }) return Kind.Username
        return Kind.None
    }
}
