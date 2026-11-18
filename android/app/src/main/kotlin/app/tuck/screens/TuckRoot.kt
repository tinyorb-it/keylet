package app.tuck.screens

import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import app.tuck.AppModel
import app.tuck.ui.TuckTheme

/** The app root: switches on [AppModel.phase]. Each locked or unlocked session gets a fresh back stack. */
@Composable
fun TuckRoot(model: AppModel, strengthScore: (String) -> Int) {
    TuckTheme {
        val phase by model.phase.collectAsStateWithLifecycle()
        val sessionId by model.sessionId.collectAsStateWithLifecycle()
        when (val p = phase) {
            AppModel.Phase.Loading -> LoadingScreen()
            AppModel.Phase.NoVault -> OnboardingScreen(model, strengthScore)
            is AppModel.Phase.Onboarding -> OnboardingKit(model, p.kit)
            AppModel.Phase.Locked -> key(sessionId) { LockedNav(model, strengthScore) }
            AppModel.Phase.Unlocked -> key(sessionId) { MainNav(model, strengthScore) }
        }
    }
}

@Composable
private fun LockedNav(model: AppModel, strengthScore: (String) -> Int) {
    val nav = rememberNavController()
    NavHost(nav, startDestination = "unlock") {
        composable("unlock") { UnlockScreen(model, onForgot = { nav.navigate("recovery") }) }
        composable("recovery") { RecoveryScreen(model, strengthScore, onClose = { nav.popBackStack() }) }
    }
}
