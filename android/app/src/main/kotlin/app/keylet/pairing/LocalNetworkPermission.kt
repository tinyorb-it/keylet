package app.keylet.pairing

/** Whether to ask for `ACCESS_LOCAL_NETWORK` before pairing: a run-time permission from API 37 (ADR 0004 section 9). */
fun needsLocalNetworkPermission(sdk: Int, granted: Boolean): Boolean = sdk >= 37 && !granted
