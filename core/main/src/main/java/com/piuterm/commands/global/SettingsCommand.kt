package com.piuterm.commands.global

import android.content.Intent
import android.view.KeyEvent
import com.piuterm.activities.settings.SettingsActivity
import com.piuterm.commands.ActionContext
import com.piuterm.commands.GlobalCommand
import com.piuterm.commands.KeyCombination
import com.piuterm.icons.Icon
import com.piuterm.resources.drawables
import com.piuterm.resources.getString
import com.piuterm.resources.strings

class SettingsCommand : GlobalCommand() {
    override val id: String = "global.settings"

    override fun getLabel(): String = strings.settings.getString()

    override fun action(context: ActionContext) {
        val activity = context.currentActivity
        activity.startActivity(Intent(activity, SettingsActivity::class.java))
    }

    override fun getIcon(): Icon = Icon.ResourceIcon(drawables.settings)

    override val defaultKeybinds: KeyCombination = KeyCombination(keyCode = KeyEvent.KEYCODE_COMMA, ctrl = true)
}
