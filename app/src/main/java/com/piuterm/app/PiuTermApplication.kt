package com.piuterm.app

import com.piuterm.App
import com.piuterm.TerminalFeature
import com.piuterm.feature.FeatureRegistry
import com.piuterm.terminal.RustTerminalRenderer
import com.piuterm.terminal.RustTerminalView
import com.piuterm.terminal.USE_RUST_TERMINAL

class PiuTermApplication : App() {
    override fun onCreate() {
        super.onCreate()

        // The Rust renderer stays opt-in until on-device Proot verification.
        if (USE_RUST_TERMINAL) {
            RustTerminalRenderer.register { RustTerminalView() }
        }

        // Register pluggable features. This build only ships the terminal.
        FeatureRegistry.register(TerminalFeature())

        // Initialize features
        FeatureRegistry.initFeatures(this)
    }
}
