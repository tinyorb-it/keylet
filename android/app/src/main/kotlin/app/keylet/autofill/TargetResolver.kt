package app.keylet.autofill

/** Decides who a fill request is for (ADR 0004 section 8). Null means fill nothing and offer nothing. */
object TargetResolver {
    fun resolve(pkg: String, webDomain: String?, verifier: BrowserVerifier): Target? {
        val domain = webDomain?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
        if (verifier.isListed(pkg)) {
            // A listed package whose signature fails is an impostor; a browser with no domain has nothing to match.
            if (!verifier.isVerifiedBrowser(pkg)) return null
            return domain?.let { Target.Web(it) }
        }
        // Unlisted app (possibly with an in-app WebView): only an androidapp:// match.
        return Target.App(pkg)
    }
}
