package app.keylet.pairing

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Test

class PairingPicturesTest {
    @Test fun namesMatchTheCoreTable() {
        val source = File("../../core/keylet-pair/src/emoji.rs").readText()
        val core = Regex("""(?m)^\s+e\("([^"]+)", "([^"]+)"\),""").findAll(source)
            .associate { it.groupValues[1] to it.groupValues[2] }
        assertEquals(64, core.size)
        assertEquals(core, PAIRING_PICTURE_NAMES)
    }
}
