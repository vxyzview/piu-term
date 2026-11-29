package com.xyzterm.app

import com.xyzterm.App
import com.xyzterm.TerminalFeature
import com.xyzterm.feature.FeatureRegistry
import com.xyzterm.terminal.RustTerminalRenderer
import com.xyzterm.terminal.RustTerminalView
import com.xyzterm.terminal.USE_RUST_TERMINAL

class XyzTermApplication : App() {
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
