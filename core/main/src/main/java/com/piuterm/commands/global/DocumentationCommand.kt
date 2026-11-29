package com.piuterm.commands.global

import android.view.KeyEvent
import com.piuterm.commands.ActionContext
import com.piuterm.commands.GlobalCommand
import com.piuterm.commands.KeyCombination
import com.piuterm.icons.Icon
import com.piuterm.icons.Menu_book
import com.piuterm.icons.XyzIcons
import com.piuterm.resources.getString
import com.piuterm.resources.strings
import com.piuterm.utils.openUrl

class DocumentationCommand : GlobalCommand() {
    override val id: String = "global.documentation"

    override fun getLabel(): String = strings.docs.getString()

    override fun getIcon(): Icon = Icon.VectorIcon(XyzIcons.Menu_book)

    override fun action(context: ActionContext) {
        val url = "https://github.com/vxyzview/piuterm#readme"
        context.currentActivity.openUrl(url)
    }

    override val defaultKeybinds: KeyCombination = KeyCombination(keyCode = KeyEvent.KEYCODE_F1)
}
