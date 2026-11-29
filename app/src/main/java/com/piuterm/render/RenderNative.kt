package com.piuterm.render

import android.view.Surface

/**
 * JNI declarations for the Rust render bridge. No rendering or parsing happens
 * in Kotlin: these calls only report Android surface/lifecycle state and ask
 * Rust to produce frames.
 *
 * Native entry points live in `rust/app/src/render_bridge.rs`. Only one surface
 * is active at a time, matching the app's single terminal screen.
 */
internal object RenderNative {
    init {
        System.loadLibrary("piuterm")
    }

    /** Acquires the Android `ANativeWindow` for [surface] and starts the render thread. */
    @JvmStatic external fun createRenderSurface(surface: Surface): Boolean

    @JvmStatic external fun destroyRenderSurface(): Boolean

    @JvmStatic
    external fun resizeRenderSurface(
        width: Int,
        height: Int,
        density: Float,
    ): Boolean

    /** JSON: `{"sessionHandle": <long>, "fontSizeSp": <float>}`. */
    @JvmStatic external fun setRenderConfiguration(config: String): Boolean

    /** Reports the actual backend; the current bridge only wires `software`. */
    @JvmStatic external fun getRenderBackend(): String?

    /** Pumps the attached session and enqueues one snapshot for the render thread. */
    @JvmStatic external fun requestRender(): Boolean

    /** JSON with state, geometry, font identity and measured frame timings. */
    @JvmStatic external fun getRenderStatistics(): String?

    /** JSON: `{"family": "monospace", "sizeSp": 14}`. */
    @JvmStatic external fun setFontConfiguration(config: String): Boolean

    /** JSON ARGB ints: `{"foreground": -1, "background": -16777216, "cursor": -65536}`. */
    @JvmStatic external fun setTerminalTheme(config: String): Boolean

    /** Android lifecycle: `resumed`, `paused`, `start`, `stopped`, `destroyed`. */
    @JvmStatic external fun onRenderLifecycleChanged(state: String): Boolean
}
