package app.keylet.policy

import app.keylet.core.ffi.ItemKind
import app.keylet.core.ffi.ItemSummary

/** Android has screens for logins only; other kinds (from a joined vault) are listed but not shown or edited. */
val ItemSummary.isLogin: Boolean get() = kind == ItemKind.LOGIN
