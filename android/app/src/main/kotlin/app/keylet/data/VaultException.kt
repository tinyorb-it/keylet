package app.keylet.data

/** Failures the repository raises itself; everything else from the core is a `KeyletException`. */
sealed class VaultException(message: String) : Exception(message) {
    class NoVault : VaultException("no vault")
    class AlreadyExists : VaultException("vault already exists")
    class Storage(detail: String) : VaultException(detail)
    class PairingStopped : VaultException("pairing stopped")
}
