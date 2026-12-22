package app.keylet.autofill

import android.text.InputType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class StructureParserTest {
    private class Node(
        override val id: Int? = null,
        override val children: List<FieldNode<Int>> = emptyList(),
        override val isText: Boolean = true,
        override val isVisible: Boolean = true,
        override val autofillHints: List<String> = emptyList(),
        override val inputType: Int = InputType.TYPE_CLASS_TEXT,
        override val htmlAttributes: Map<String, String> = emptyMap(),
        override val isHtmlInput: Boolean = htmlAttributes.isNotEmpty(),
        override val idEntry: String? = null,
        override val hint: String? = null,
        override val webDomain: String? = null,
    ) : FieldNode<Int>

    private fun parse(vararg n: Node) = StructureParser.parse(n.toList())
    private fun group(vararg n: Node, domain: String? = null) = Node(children = n.toList(), isText = false, webDomain = domain)

    @Test fun hintsWin() {
        val r = parse(group(Node(1, autofillHints = listOf("username")), Node(2, autofillHints = listOf("password"))))!!
        assertEquals(1, r.username); assertEquals(2, r.password)
    }

    @Test fun inputTypeVariations() {
        val r = parse(group(
            Node(1, inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS),
            Node(2, inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD),
        ))!!
        assertEquals(1, r.username); assertEquals(2, r.password)
        assertEquals(3, parse(Node(3, inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD))!!.password)
        assertEquals(4, parse(Node(4, inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD))!!.password)
        assertEquals(5, parse(Node(5, inputType = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD))!!.password)
    }

    @Test fun htmlTypes() {
        val r = parse(group(
            Node(1, htmlAttributes = mapOf("type" to "email")),
            Node(2, htmlAttributes = mapOf("type" to "password")),
        ))!!
        assertEquals(1, r.username); assertEquals(2, r.password)
    }

    @Test fun htmlNewPasswordIsNotFilled() {
        assertNull(parse(Node(2, htmlAttributes = mapOf("type" to "password", "autocomplete" to "new-password"))))
        assertNull(parse(Node(2, autofillHints = listOf("newPassword"))))
    }

    @Test fun textHeuristics() {
        val r = parse(group(Node(1, idEntry = "login_name"), Node(2, hint = "Enter your Password")))!!
        assertEquals(1, r.username); assertEquals(2, r.password)
        assertEquals(7, parse(Node(6, idEntry = "user"), Node(7, idEntry = "pass_field"))!!.password)
        assertNull(parse(Node(1, idEntry = "passport_number")))
    }

    @Test fun noPasswordFieldMeansNoLogin() {
        assertNull(parse(Node(1, autofillHints = listOf("username"))))
        assertNull(parse(Node(1, idEntry = "search_box")))
        assertNull(parse())
    }

    @Test fun hiddenAndNonTextFieldsAreIgnored() {
        assertNull(parse(Node(1, autofillHints = listOf("password"), isVisible = false)))
        assertNull(parse(Node(1, autofillHints = listOf("password"), isText = false)))
        assertNull(parse(Node(null, autofillHints = listOf("password"))))
    }

    @Test fun usernameIsTheClosestOneBeforeThePassword() {
        val r = parse(group(
            Node(1, autofillHints = listOf("emailAddress")),
            Node(2, autofillHints = listOf("username")),
            Node(3, autofillHints = listOf("password")),
            Node(4, autofillHints = listOf("username")),
        ))!!
        assertEquals(2, r.username)
        assertEquals(listOf(2, 3), r.ids)
    }

    @Test fun usernameAfterThePasswordIsUsedWhenNothingPrecedes() {
        val r = parse(Node(3, autofillHints = listOf("password")), Node(4, autofillHints = listOf("username")))!!
        assertEquals(4, r.username)
    }

    @Test fun passwordOnlyScreensHaveNoUsername() {
        val r = parse(Node(1, autofillHints = listOf("password")))!!
        assertNull(r.username); assertEquals(listOf(1), r.ids)
    }

    @Test fun passwordNodesDomainIsReported() {
        val r = parse(group(Node(1, autofillHints = listOf("password")), domain = " Example.com "))
        assertNotNull(r)
        assertEquals("Example.com", r!!.webDomain)
        assertNull(parse(Node(1, autofillHints = listOf("password")))!!.webDomain)
    }

    @Test fun domainComesFromThePasswordNodeNotAnEarlierOrSiblingNode() {
        val r = parse(
            Node(webDomain = "bank.com", isText = false),
            group(Node(5, webDomain = "bank.com", autofillHints = listOf("username"), isText = false)),
            group(Node(1, autofillHints = listOf("password")), domain = "evil.com"),
        )!!
        assertEquals("evil.com", r.webDomain)
    }

    @Test fun ownDomainBeatsAncestorDomain() {
        val r = parse(group(Node(1, autofillHints = listOf("password"), webDomain = "inner.com"), domain = "outer.com"))!!
        assertEquals("inner.com", r.webDomain)
    }

    @Test fun usernameAndPasswordOnDifferentDomainsFillNothing() {
        assertNull(parse(
            group(Node(1, autofillHints = listOf("username")), domain = "bank.com"),
            group(Node(2, autofillHints = listOf("password")), domain = "evil.com"),
        ))
        assertNotNull(parse(
            group(Node(1, autofillHints = listOf("username")), Node(2, autofillHints = listOf("password")), domain = "a.com"),
        ))
    }
}
