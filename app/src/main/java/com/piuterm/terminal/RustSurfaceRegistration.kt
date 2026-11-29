package com.piuterm.terminal

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView

/**
 * Opt-in hook for the native SurfaceView renderer.
 *
 * Wire from `PiuTermApplication.onCreate` inside `if (USE_RUST_TERMINAL)` by
 * registering `RustSurfaceRenderer.Content()` instead of `RustTerminalView()`.
 * The flag is false in shipped builds, so default behavior is unchanged.
 */
object RustSurfaceRenderer {
    @Composable
    fun Content() {
        AndroidView(
            factory = { context -> PiuTermSurfaceView(context) },
            modifier = Modifier.fillMaxSize(),
        )
    }
}
