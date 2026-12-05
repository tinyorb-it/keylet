package app.keylet.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import app.keylet.AppModel
import app.keylet.BiometricController
import app.keylet.ui.KeyletTheme

/** The app root: switches on [AppModel.phase]. Each locked or unlocked session gets a fresh back stack. */
@Composable
fun KeyletRoot(model: AppModel, strengthScore: (String) -> Int, biometric: BiometricController? = null) {
    KeyletTheme {
        val phase by model.phase.collectAsStateWithLifecycle()
        val sessionId by model.sessionId.collectAsStateWithLifecycle()
        when (val p = phase) {
            AppModel.Phase.Loading -> LoadingScreen()
            AppModel.Phase.NoVault -> OnboardingScreen(model, strengthScore)
            is AppModel.Phase.Onboarding -> OnboardingKit(model, p.kit)
            AppModel.Phase.Locked -> key(sessionId) { LockedNav(model, strengthScore, biometric) }
            AppModel.Phase.Unlocked -> key(sessionId) { MainNav(model, strengthScore, biometric) }
        }
    }
}

@Composable
private fun LockedNav(model: AppModel, strengthScore: (String) -> Int, biometric: BiometricController?) {
    val nav = rememberNavController()
    NavHost(nav, startDestination = "unlock") {
        composable("unlock") { UnlockScreen(model, onForgot = { nav.navigate("recovery") }, biometric = biometric) }
        composable("recovery") { RecoveryScreen(model, strengthScore, onClose = { nav.popBackStack() }) }
    }
}
