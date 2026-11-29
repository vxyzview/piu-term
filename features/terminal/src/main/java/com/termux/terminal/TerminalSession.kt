package com.termux.terminal

import org.json.JSONObject

internal data class NativeSnapshot(
    val row: Int,
    val column: Int,
    val title: String?,
    val screen: String,
    val styles: LongArray,
)

private fun parseSnapshot(json: String?): NativeSnapshot? =
    runCatching {
        val value = json ?: return null
        val objectValue = JSONObject(value)
        val array = objectValue.optJSONArray("styles")
        val styles =
            if (array != null) LongArray(array.length()) { index -> array.optLong(index) } else LongArray(0)
        NativeSnapshot(
            row = objectValue.optInt("row"),
            column = objectValue.optInt("col"),
            title = objectValue.optString("title").takeIf { it.isNotEmpty() },
            screen = objectValue.optString("screen"),
            styles = styles,
        )
    }
        .getOrNull()

/**
 * Compatibility shell session. The Rust core owns the PTY, the VT grid and the process;
 * this class only holds the opaque handle and forwards input, snapshots and callbacks.
 *
 * shortcut: the JNI createSession API takes only a shell path, so cwd/args/env from the
 * Termux constructor cannot be applied here, and the snapshot exposes no scrollback or exit signal.
 */
class TerminalSession(
    shell: String,
    private val workingDir: String,
    args: Array<String>,
    env: Array<String>,
    transcriptRows: Int,
    private var sessionClient: TerminalSessionClient?,
) {
    private val handle: Long = NativeBridge.createSession(shell, DEFAULT_COLUMNS, DEFAULT_ROWS)
    val emulator: TerminalEmulator? = if (handle != 0L) TerminalEmulator(handle, DEFAULT_COLUMNS, DEFAULT_ROWS) else null

    private var title: String? = null
    private var lastScreen: String? = null
    private var exitedNotified = false
    private var closed = false

    fun write(text: String) {
        if (handle != 0L) NativeBridge.writeInput(handle, text.toByteArray(Charsets.UTF_8))
    }

    fun getCwd(): String? = workingDir

    fun getTitle(): String? = title

    /** No exit-code or signal is published by the native API, so a finished session reports success. */
    fun getExitStatus(): Int = 0

    val isRunning: Boolean
        get() = !closed && !exitedNotified && handle != 0L && NativeBridge.getSessionState(handle) == "running"

    fun finishIfRunning() {
        if (handle == 0L || closed) return
        val wasRunning = isRunning
        closed = true
        NativeBridge.closeSession(handle)
        if (!exitedNotified) {
            exitedNotified = true
            if (wasRunning) sessionClient?.onSessionFinished(this)
        }
    }

    fun updateTerminalSessionClient(client: TerminalSessionClient) {
        sessionClient = client
    }

    fun onCopyTextToClipboard(text: String) {
        sessionClient?.onCopyTextToClipboard(this, text)
    }

    internal fun resize(
        columns: Int,
        rows: Int,
    ) {
        if (handle != 0L && NativeBridge.resizeTerminal(handle, columns, rows)) {
            emulator?.mColumns = columns
            emulator?.mRows = rows
        }
    }

    /** Drains native output and republishes the resulting snapshot; called from the attached view. */
    internal fun pump() {
        if (handle == 0L || closed) return
        val output = NativeBridge.readOutput(handle)
        val snapshot = parseSnapshot(NativeBridge.sessionSnapshot(handle))
        if (snapshot != null) {
            emulator?.update(snapshot.screen, snapshot.styles, snapshot.row, snapshot.column)
            val nextTitle = snapshot.title?.takeIf { it.isNotBlank() }
            if (nextTitle != title) {
                title = nextTitle
                sessionClient?.onTitleChanged(this)
            }
            if (snapshot.screen != lastScreen) {
                lastScreen = snapshot.screen
                sessionClient?.onTextChanged(this)
            }
        }
        if (output.contains(BELL_BYTE)) sessionClient?.onBell(this)
        if (!exitedNotified && NativeBridge.getSessionState(handle) == "exited") {
            exitedNotified = true
            sessionClient?.onSessionFinished(this)
        }
    }

    private companion object {
        const val DEFAULT_COLUMNS = 80
        const val DEFAULT_ROWS = 24
        const val BELL_BYTE: Byte = 7
    }
}
