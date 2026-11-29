package com.termux.terminal

import org.json.JSONObject

internal data class NativeSnapshot(
    val row: Int,
    val column: Int,
    val title: String?,
    val screen: String,
    val styles: LongArray,
    val transcript: String,
    val scrollbackRows: Int,
    val cwd: String?,
    val exitCode: Int?,
)

private fun parseSnapshot(json: String?): NativeSnapshot? = runCatching {
    val value = json ?: return null
    val objectValue = JSONObject(value)
    val array = objectValue.optJSONArray("styles")
    val styles = if (array != null) LongArray(array.length()) { index -> array.optLong(index) } else LongArray(0)
    NativeSnapshot(
        row = objectValue.optInt("row"),
        column = objectValue.optInt("col"),
        title = objectValue.optString("title").takeIf { it.isNotEmpty() },
        screen = objectValue.optString("screen"),
        styles = styles,
        transcript = objectValue.optString("transcript"),
        scrollbackRows = objectValue.optInt("scrollbackRows"),
        cwd = (objectValue.opt("cwd") as? String)?.takeIf { it.isNotEmpty() },
        exitCode = (objectValue.opt("exitCode") as? Number)?.toInt(),
    )
}
    .getOrNull()

/** Termux passes `-c` plus the command as argv; the native API takes one shell command string. */
private fun argsToCommand(args: Array<String>): String =
    when {
        args.isEmpty() -> ""
        args[0] == "-c" -> args.drop(1).joinToString(" ")
        else -> args.joinToString(" ") { shellQuote(it) }
    }

private fun shellQuote(value: String): String = "'" + value.replace("'", "'\\''") + "'"

/**
 * Compatibility shell session. The Rust core owns the PTY, the VT grid and the process; this class only holds the
 * opaque handle and forwards input, snapshots and callbacks.
 *
 * shortcut: `env` and the requested transcript size from the Termux constructor are still ignored; the native session
 * inherits the app environment and keeps its own scrollback budget.
 */
class TerminalSession(
    shell: String,
    workingDir: String,
    args: Array<String>,
    env: Array<String>,
    transcriptRows: Int,
    private var sessionClient: TerminalSessionClient?,
) {
    private val command = argsToCommand(args)
    private val handle: Long = NativeBridge.createSession(shell, command, workingDir, DEFAULT_COLUMNS, DEFAULT_ROWS)
    val emulator: TerminalEmulator? =
        if (handle != 0L) TerminalEmulator(handle, DEFAULT_COLUMNS, DEFAULT_ROWS) else null

    private var title: String? = null
    private var lastScreen: String? = null
    private var lastCwd: String? = null
    private var lastExitStatus: Int = EXIT_STATUS_UNKNOWN
    private var exitedNotified = false
    private var closed = false

    fun write(text: String) {
        if (handle != 0L) NativeBridge.writeInput(handle, text.toByteArray(Charsets.UTF_8))
    }

    /** Real cwd from the session snapshot, cached after close; "unknown" while Rust has none. */
    fun getCwd(): String? = lastCwd ?: "unknown"

    fun getTitle(): String? = title

    /** Real exit code (negative for a signal) from Rust, cached after close; [EXIT_STATUS_UNKNOWN] if unavailable. */
    fun getExitStatus(): Int = lastExitStatus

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
            emulator?.update(
                snapshot.screen,
                snapshot.styles,
                snapshot.row,
                snapshot.column,
                snapshot.transcript,
                snapshot.scrollbackRows,
            )
            if (snapshot.cwd != null) lastCwd = snapshot.cwd
            if (snapshot.exitCode != null) lastExitStatus = snapshot.exitCode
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

    companion object {
        /** Returned by [getExitStatus] when Rust has no exit status yet (or the session is gone). */
        const val EXIT_STATUS_UNKNOWN = Int.MIN_VALUE

        private const val DEFAULT_COLUMNS = 80
        private const val DEFAULT_ROWS = 24
        private const val BELL_BYTE: Byte = 7
    }
}
