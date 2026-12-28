package app.keylet.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import app.keylet.AppModel
import app.keylet.BiometricController
import app.keylet.R

private object Routes {
    const val VAULT = "vault"
    const val CODES = "codes"
    const val GENERATE = "generate"
    const val SETTINGS = "settings"
    const val CHANGE_PASSWORD = "settings/password"
    const val RECOVERY_KIT = "settings/kit"
    const val TRASH = "settings/trash"
    const val DEVICES = "settings/devices"
    const val ADD_DEVICE = "settings/devices/add"
    const val REMOVE_DEVICE = "settings/devices/remove/{id}"
    fun removeDevice(id: String) = "settings/devices/remove/$id"
    const val ITEM = "item/{id}"
    const val EDITOR = "editor?id={id}"
    fun item(id: String) = "item/$id"
    fun edit(id: String?) = if (id == null) "editor" else "editor?id=$id"
}

private class Tab(val route: String, val label: Int, val icon: ImageVector)

private val tabs = listOf(
    Tab(Routes.VAULT, R.string.tab_vault, Icons.Filled.Home),
    Tab(Routes.CODES, R.string.tab_codes, Icons.Filled.Check),
    Tab(Routes.GENERATE, R.string.tab_generate, Icons.Filled.Refresh),
    Tab(Routes.SETTINGS, R.string.tab_settings, Icons.Filled.Settings),
)

/**
 * The unlocked app. Lives only while the phase is Unlocked (the root keys it by session), so locking drops the
 * whole back stack and the next unlock starts on the Vault tab.
 */
@Composable
fun MainNav(model: AppModel, strengthScore: (String) -> Int, biometric: BiometricController? = null) {
    val nav = rememberNavController()
    if (biometric != null) ReEnableBiometricDialog(biometric)
    NavHost(nav, startDestination = Routes.VAULT) {
        composable(Routes.VAULT) {
            val canEdit by model.canEdit.collectAsStateWithLifecycle()
            val newLogin = stringResource(R.string.vault_new_login)
            TabScaffold(model, nav, Routes.VAULT, fab = {
                if (canEdit) ExtendedFloatingActionButton(
                    onClick = { nav.navigate(Routes.edit(null)) },
                    // The merged node of the extended FAB carried no text, so TalkBack read an unnamed button.
                    modifier = Modifier.semantics { contentDescription = newLogin },
                    icon = { Icon(Icons.Filled.Add, contentDescription = null) },
                    text = { Text(stringResource(R.string.vault_new_login)) },
                )
            }) {
                VaultTab(model, onOpen = { nav.navigate(Routes.item(it)) }, onNew = { nav.navigate(Routes.edit(null)) })
            }
        }
        composable(Routes.CODES) { TabScaffold(model, nav, Routes.CODES) { CodesTab(model) } }
        composable(Routes.GENERATE) { TabScaffold(model, nav, Routes.GENERATE) { GenerateTab(model) } }
        composable(Routes.SETTINGS) {
            TabScaffold(model, nav, Routes.SETTINGS) {
                SettingsTab(
                    model,
                    biometric = biometric,
                    onChangePassword = { nav.navigate(Routes.CHANGE_PASSWORD) },
                    onRecoveryKit = { nav.navigate(Routes.RECOVERY_KIT) },
                    onTrash = { nav.navigate(Routes.TRASH) },
                    onDevices = { nav.navigate(Routes.DEVICES) },
                )
            }
        }
        composable(Routes.CHANGE_PASSWORD) { ChangePasswordScreen(model, strengthScore, onBack = { nav.popBackStack() }) }
        composable(Routes.RECOVERY_KIT) { KitRotationScreen(model, onBack = { nav.popBackStack() }) }
        composable(Routes.TRASH) { TrashScreen(model, onBack = { nav.popBackStack() }) }
        composable(Routes.DEVICES) {
            DevicesScreen(
                model,
                onBack = { nav.popBackStack() },
                onAdd = { nav.navigate(Routes.ADD_DEVICE) },
                onRemove = { nav.navigate(Routes.removeDevice(it)) },
            )
        }
        composable(Routes.ADD_DEVICE) { AddDeviceScreen(model, onBack = { nav.popBackStack(Routes.DEVICES, inclusive = false) }) }
        composable(Routes.REMOVE_DEVICE, arguments = listOf(navArgument("id") { type = NavType.StringType })) { entry ->
            val id = entry.arguments?.getString("id") ?: return@composable
            RemoveDeviceScreen(model, id, onBack = { nav.popBackStack(Routes.DEVICES, inclusive = false) })
        }
        composable(Routes.ITEM, arguments = listOf(navArgument("id") { type = NavType.StringType })) { entry ->
            val id = entry.arguments?.getString("id") ?: return@composable
            ItemDetailScreen(model, id, onBack = { nav.popBackStack() }, onEdit = { nav.navigate(Routes.edit(id)) })
        }
        composable(
            Routes.EDITOR,
            arguments = listOf(navArgument("id") { type = NavType.StringType; nullable = true; defaultValue = null }),
        ) { entry ->
            val id = entry.arguments?.getString("id")
            ItemEditorScreen(
                model, id,
                onCancel = { nav.popBackStack() },
                onSaved = { saved ->
                    if (id == null) {
                        nav.navigate(Routes.item(saved)) { popUpTo(Routes.EDITOR) { inclusive = true } }
                    } else {
                        nav.popBackStack()
                    }
                },
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun TabScaffold(
    model: AppModel,
    nav: NavHostController,
    route: String,
    fab: @Composable () -> Unit = {},
    content: @Composable () -> Unit,
) {
    val title = stringResource(tabs.first { it.route == route }.label)
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title, modifier = Modifier.semantics { heading() }) },
                actions = {
                    IconButton(onClick = { model.lock() }) {
                        Icon(Icons.Filled.Lock, contentDescription = stringResource(R.string.lock))
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                tabs.forEach { tab ->
                    NavigationBarItem(
                        selected = tab.route == route,
                        onClick = {
                            if (tab.route != route) nav.navigate(tab.route) {
                                popUpTo(nav.graph.findStartDestination().id) { saveState = true }
                                launchSingleTop = true
                                restoreState = true
                            }
                        },
                        icon = { Icon(tab.icon, contentDescription = null) },
                        label = { Text(stringResource(tab.label)) },
                    )
                }
            }
        },
        floatingActionButton = fab,
    ) { padding ->
        Box(Modifier.padding(padding).fillMaxSize()) { content() }
    }
}
