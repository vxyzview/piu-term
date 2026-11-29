package com.piuterm.commands.global

import android.content.Intent
import android.view.KeyEvent
import com.piuterm.activities.terminal.Terminal
import com.piuterm.commands.ActionContext
import com.piuterm.commands.GlobalCommand
import com.piuterm.commands.KeyCombination
import com.piuterm.feature.FeatureRegistry
import com.piuterm.icons.Icon
import com.piuterm.resources.drawables
import com.piuterm.resources.getString
import com.piuterm.resources.strings

object TerminalCommand : GlobalCommand() {
    override val id: String = "global.terminal"

    override fun getLabel(): String = strings.terminal.getString()

    override fun action(context: ActionContext) {
        val activity = context.currentActivity
        val intent = Intent(activity, Terminal::class.java)
        activity.startActivity(intent)
    }

    override fun isSupported(): Boolean = FeatureRegistry.isEnabled("feature_terminal")

    override fun getIcon(): Icon = Icon.ResourceIcon(drawables.terminal)

    override val defaultKeybinds: KeyCombination = KeyCombination(keyCode = KeyEvent.KEYCODE_J, ctrl = true)
}
