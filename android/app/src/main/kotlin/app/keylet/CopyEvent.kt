package app.keylet

enum class CopyKind { Password, Username, Code }

/** What the last copy was, so the UI can flash "Copied". [id] is unique per copy. */
data class CopyEvent(val id: Long, val itemId: String, val kind: CopyKind)
