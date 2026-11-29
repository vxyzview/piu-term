package com.piuterm.exec

import com.piuterm.file.child
import com.piuterm.file.localDir
import com.piuterm.file.sandboxDir
import com.piuterm.file.sandboxHomeDir

fun isTerminalInstalled(): Boolean {
    val rootfs =
        sandboxDir().listFiles()?.filter {
            it.absolutePath != sandboxHomeDir().absolutePath &&
                it.absolutePath != sandboxDir().child("tmp").absolutePath
        } ?: emptyList()

    return localDir().child(".terminal_setup_ok_DO_NOT_REMOVE").exists() && rootfs.isNotEmpty()
}
