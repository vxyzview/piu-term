package com.piuterm.terminal

import androidx.compose.runtime.Composable

/**
 * Opt-in switch for the Rust terminal renderer.
 *
 * Kept false until the Rust Proot runtime has been verified on a real device; shipped builds must keep using the Termux
 * renderer. Flipping this is a UI swap only — session/service wiring stays Termux-owned.
 *
 * The Rust composable itself lives in :app (`RustTerminalView`), which this library module cannot depend on, so :app
 * must also call [RustTerminalRenderer.register] (e.g. from Application.onCreate). Until it does, the Termux view
 * remains in place even when this flag is true.
 */
const val USE_RUST_TERMINAL = false

/**
 * Slot for the Rust renderer supplied by :app. See [USE_RUST_TERMINAL].
 *
 * Keeping the composable behind a registration point avoids a reverse Gradle dependency from :features:terminal to
 * :app.
 */
object RustTerminalRenderer {
    // Register once before the terminal screen is composed; late swaps are not observed.
    private var content: (@Composable () -> Unit)? = null

    fun register(content: @Composable () -> Unit) {
        this.content = content
    }

    internal val isRegistered: Boolean
        get() = content != null

    @Composable
    fun Content() {
        content?.invoke()
    }
}
