package app.keylet.pairing

import app.keylet.core.ffi.KdfClass
import app.keylet.core.ffi.KeyletVault
import app.keylet.core.ffi.LoginInput
import app.keylet.core.ffi.PairPhase
import app.keylet.core.ffi.generateDeviceKeys
import app.keylet.core.ffi.newVaultId
import app.keylet.core.ffi.pairStartSponsor
import app.keylet.data.KeystoreDeviceKeyStore
import app.keylet.data.VaultRepository
import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import javax.crypto.KeyGenerator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Test

/** The real core on both sides, over 127.0.0.1. */
class JoinModelCoreTest {
    @Test fun joinsARealSponsorOverLoopback(): Unit = runBlocking {
        val pw = "correct horse battery staple"
        val root = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletpair").toFile()
        val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        val scope = CoroutineScope(main)
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        val dir = File(root, "vault")
        val repo = VaultRepository(File(dir, "vault.keyletdb"), KeystoreDeviceKeyStore(dir) { key }, { key })
        val sponsorKeys = generateDeviceKeys()
        val owner = KeyletVault.create(
            File(root, "sponsor.keyletdb").path, pw, KdfClass.CONSTRAINED, sponsorKeys, newVaultId(),
        )
        owner.add(LoginInput("Shared", "me", "s3cret", listOf("https://m.example.com"), "", null, false))
        val sponsor = pairStartSponsor(owner, sponsorKeys, "macOS")
        try {
            val joined = CompletableDeferred<Unit>()
            val network = object : JoinNetwork {
                override suspend fun hosts() = listOf("127.0.0.1")
            }
            val model = JoinModel(scope, repo, network, { System.nanoTime() / 1_000_000 }) { joined.complete(Unit) }
            withTimeout(60_000) {
                withContext(main) { model.submit(sponsor.code()!!) }
                val confirm = model.step.first { it is JoinStep.Confirm || it is JoinStep.Failed } as JoinStep.Confirm
                while (sponsor.status().phase != PairPhase.CONFIRM) delay(50)
                assertEquals(sponsor.status().sas, confirm.sas)
                withContext(main) { model.submitPassword(pw) }
                sponsor.deliver(owner.sponsor(pw, sponsor.joinerRecord()!!))
                joined.await()
            }
            assertEquals(listOf("Shared"), repo.items().map { it.title })
        } finally {
            sponsor.cancel()
            sponsor.destroy()
            owner.destroy()
            repo.close()
            scope.cancel()
            main.close()
            root.deleteRecursively()
        }
    }
}
