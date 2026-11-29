package com.piuterm.activities.settings

import android.provider.Settings
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import com.piuterm.animations.NavigationAnimationTransitions
import com.piuterm.settings.SettingsRegistry
import com.piuterm.settings.SettingsScreen
import com.piuterm.settings.about.AboutScreen
import com.piuterm.settings.app.SettingsAppScreen
import com.piuterm.settings.debugOptions.AppLogs
import com.piuterm.settings.debugOptions.DeveloperOptions
import com.piuterm.settings.keybinds.KeybindingsScreen
import com.piuterm.settings.language.LanguageScreen
import com.piuterm.settings.support.Support
import com.piuterm.settings.theme.ThemeScreen

@Composable
fun SettingsNavHost(navController: NavHostController, activity: SettingsActivity) {
    // System "Remove animations" setting; avoid tying this to an unstable
    // Compose animation API.
    val context = LocalContext.current
    val reduceMotion =
        remember(context) {
            Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
        }
    NavHost(
        navController = navController,
        startDestination = SettingsRoutes.Settings.route,
        enterTransition = { NavigationAnimationTransitions.enterTransition(reduceMotion) },
        exitTransition = { NavigationAnimationTransitions.exitTransition(reduceMotion) },
        popEnterTransition = { NavigationAnimationTransitions.popEnterTransition(reduceMotion) },
        popExitTransition = { NavigationAnimationTransitions.popExitTransition(reduceMotion) },
    ) {
        composable(SettingsRoutes.Settings.route) { SettingsScreen(navController) }
        composable(SettingsRoutes.AppSettings.route) { SettingsAppScreen(activity, navController) }
        composable(SettingsRoutes.Keybindings.route) { KeybindingsScreen() }

        composable(SettingsRoutes.About.route) { AboutScreen() }

        composable(SettingsRoutes.DeveloperOptions.route) { DeveloperOptions(navController = navController) }
        composable(SettingsRoutes.AppLogs.route) { AppLogs() }
        composable(SettingsRoutes.Support.route) { Support() }
        composable(SettingsRoutes.LanguageScreen.route) { LanguageScreen() }
        composable(SettingsRoutes.Themes.route) { ThemeScreen(navController) }

        SettingsRegistry.routes.forEach { customRoute ->
            composable(customRoute.route, arguments = customRoute.arguments) { backStackEntry ->
                customRoute.content(navController, backStackEntry)
            }
        }
    }
}
