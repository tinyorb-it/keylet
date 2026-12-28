package app.keylet.pairing

import app.keylet.core.ffi.LoginInput
import app.keylet.data.Admission
import app.keylet.data.DeviceState
import app.keylet.data.KeystoreDeviceKeyStore
import app.keylet.data.VaultGateway
import app.keylet.data.VaultMessages
import app.keylet.data.VaultRepository
import java.io.File
import java.nio.file.Files
import java.util.concurrent.Executors
import javax.crypto.KeyGenerator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Test

/** The sponsor model on a real vault, joined by the real join model, over 127.0.0.1. */
class SponsorModelCoreTest {
    private val pw = "correct horse battery staple"

    private class Env(val owner: VaultRepository, val joiner: VaultRepository) {
        val main = Executors.newSingleThreadExecutor().asCoroutineDispatcher()
        val scope = CoroutineScope(main)
        val joined = CompletableDeferred<Unit>()
        var rights = 0
        val refusals = mutableListOf<Exception>()
        val join = JoinModel(
            scope, joiner,
            object : JoinNetwork { override suspend fun hosts() = listOf("127.0.0.1") },
            { System.nanoTime() / 1_000_000 },
        ) { joined.complete(Unit) }

        fun sponsor(vault: VaultGateway) = SponsorModel(
            scope, vault, PairingAdvert.None, { System.nanoTime() / 1_000_000 },
            object : PasswordGate {
                override fun remainingLockoutMs() = 0L
                override fun right() { rights++ }
                override fun refused(e: Exception) { refusals += e }
                override fun devicesChanged() {}
            },
        )
    }

    private fun withEnv(body: suspend Env.() -> Unit): Unit = runBlocking {
        val root = Files.createTempDirectory(File("/private/tmp").toPath(), "keyletsponsor").toFile()
        val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        fun repo(name: String): VaultRepository {
            val dir = File(root, name)
            return VaultRepository(File(dir, "vault.keyletdb"), KeystoreDeviceKeyStore(dir) { key }, { key })
        }
        val env = Env(repo("owner"), repo("joiner"))
        try {
            env.owner.create(pw)
            env.owner.add(LoginInput("Shared", "me", "s3cret", listOf("https://m.example.com"), "", null, false))
            withTimeout(90_000) { env.body() }
        } finally {
            env.scope.cancel()
            env.owner.close()
            env.joiner.close()
            env.main.close()
            root.deleteRecursively()
        }
    }

    /** Shows a code, lets the joiner type it, and returns once both sides show the same pictures. */
    private suspend fun Env.pair(model: SponsorModel): SponsorStep.Confirm {
        withContext(main) { model.start() }
        val code = model.step.first { it is SponsorStep.Code || it is SponsorStep.Failed } as SponsorStep.Code
        withContext(main) { join.submit(code.words) }
        val theirs = join.step.first { it is JoinStep.Confirm || it is JoinStep.Failed } as JoinStep.Confirm
        val mine = model.step.first { it is SponsorStep.Confirm || it is SponsorStep.Failed } as SponsorStep.Confirm
        assertEquals(mine.sas, theirs.sas)
        return mine
    }

    private suspend fun SponsorModel.end() = step.first {
        it is SponsorStep.Done || it is SponsorStep.Failed || it is SponsorStep.Unfinished
    }

    private suspend fun Env.assertJoined() {
        joined.await()
        assertEquals(listOf("Shared"), joiner.items().map { it.title })
        assertEquals("s3cret", joiner.login(joiner.items().single().id).password)
        val devices = owner.devices()
        assertEquals(2, devices.size)
        assertEquals(1, devices.count { it.thisDevice })
        assertEquals(listOf(DeviceState.ACTIVE, DeviceState.ACTIVE), devices.map { it.state })
        assertEquals(devices.map { it.id }.toSet(), joiner.devices().map { it.id }.toSet())
    }

    @Test fun addsADeviceThatOpensTheVault() = withEnv {
        val model = sponsor(owner)
        val shown = pair(model)
        withContext(main) {
            join.submitPassword(pw)
            model.submit(shown, pw)
        }
        assertEquals(SponsorStep.Done, model.end())
        assertJoined()
        assertEquals(emptySet<String>(), model.unfinished.value)
        assertEquals(1, rights)
    }

    @Test fun aWrongPasswordFirstThenTheRightOne() = withEnv {
        val model = sponsor(owner)
        val shown = pair(model)
        withContext(main) { model.submit(shown, "not the password") }
        val again = model.step.first { it is SponsorStep.Confirm && it !== shown } as SponsorStep.Confirm
        assertEquals(VaultMessages.WRONG_PASSWORD, again.error)
        assertEquals(1, refusals.size)
        assertEquals(1, owner.devices().size)
        withContext(main) {
            join.submitPassword(pw)
            model.submit(again, pw)
        }
        assertEquals(SponsorStep.Done, model.end())
        assertJoined()
    }

    @Test fun aJoinerThatLeavesAfterTheSaveStaysInTheList() = withEnv {
        // Cancels the joiner between the save and the sending.
        val leaving = object : VaultGateway by owner {
            override suspend fun admitDevice(
                password: String,
                joinerRecord: ByteArray,
                mayAdmit: () -> Boolean,
            ): Admission = owner.admitDevice(password, joinerRecord, mayAdmit).also {
                withContext(main) { join.cancel() }
                join.step.first { step -> step is JoinStep.Failed || step is JoinStep.Cancelled }
            }
        }
        val model = sponsor(leaving)
        val shown = pair(model)
        withContext(main) { model.submit(shown, pw) }
        // The core has no receipt from the joiner: whether the send still went through is a race. Either way the
        // device is listed, so it can be removed, and "Done" only says that the vault was sent.
        val end = model.end()
        val added = owner.devices().single { !it.thisDevice }
        if (end == SponsorStep.Done) assertEquals(emptySet<String>(), model.unfinished.value)
        else {
            assertEquals(SponsorStep.Unfinished(SponsorModel.UNCONFIRMED_MESSAGE), end)
            assertEquals(setOf(added.id), model.unfinished.value)
        }
        assertEquals(false, joiner.vaultExists())
    }
}
