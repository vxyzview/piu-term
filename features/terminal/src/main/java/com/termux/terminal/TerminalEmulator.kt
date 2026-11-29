package com.termux.terminal

/**
 * The visible screen handed to the old UI. The Rust core owns the VT parser and the grid; these methods only read the
 * plain snapshot text it publishes.
 */
class TerminalScreen internal constructor() {
    internal var lines: List<String> = emptyList()
    internal var styles: LongArray = LongArray(0)

    /** The snapshot API exposes the visible grid only, so there is no transcript to report. */
    fun getActiveTranscriptRows(): Int = 0

    fun getWordAtLocation(
        column: Int,
        row: Int,
    ): String {
        val line = lines.getOrNull(row) ?: return ""
        if (line.isEmpty()) return ""
        val at = column.coerceIn(0, line.lastIndex)
        fun delimiter(char: Char) = char.isWhitespace() || char in "\"'<>[]{}()"
        var start = at
        while (start > 0 && !delimiter(line[start - 1])) start--
        var end = at
        while (end < line.lastIndex && !delimiter(line[end + 1])) end++
        return line.substring(start, end + 1).trimEnd('.', ',', ';', '!', '?')
    }

    /** Inclusive bounds, matching the pinned terminal-view signature. */
    fun getSelectedText(
        startColumn: Int,
        startRow: Int,
        endColumn: Int,
        endRow: Int,
    ): String {
        if (lines.isEmpty()) return ""
        val from = startRow.coerceIn(0, lines.lastIndex)
        val to = endRow.coerceIn(from, lines.lastIndex)
        if (from == to) {
            val line = lines[from]
            if (line.isEmpty()) return ""
            val left = startColumn.coerceIn(0, line.lastIndex)
            val right = endColumn.coerceIn(left, line.lastIndex)
            return line.substring(left, right + 1)
        }
        return buildString {
            for (row in from..to) {
                if (row > from) append('\n')
                val line = lines[row]
                val left = if (row == from) startColumn.coerceAtLeast(0) else 0
                val right = if (row == to) endColumn else line.lastIndex + 1
                if (line.isNotEmpty())
                    append(line.substring(left.coerceAtMost(line.length), right.coerceAtMost(line.length)))
            }
        }
    }
}

/** Thin handle-side emulator: dimensions, palette and the latest Rust snapshot. */
class TerminalEmulator
internal constructor(
    internal val sessionHandle: Long,
    columns: Int,
    rows: Int,
) {
    companion object {
        const val TERMINAL_TRANSCRIPT_ROWS_MIN = 100
        const val TERMINAL_TRANSCRIPT_ROWS_MAX = 50_000
        const val TERMINAL_CURSOR_STYLE_BLOCK = 0
        const val TERMINAL_CURSOR_STYLE_UNDERLINE = 1
        const val TERMINAL_CURSOR_STYLE_BAR = 2
    }

    var mColumns: Int = columns
        internal set

    var mRows: Int = rows
        internal set

    val mColors = TerminalColors()

    internal var cursorRow = 0
    internal var cursorColumn = 0

    private val screen = TerminalScreen()

    fun getScreen(): TerminalScreen = screen

    fun getTranscriptText(): String = screen.lines.joinToString("\n")

    /** Pasting is just input; the bytes are fed to the same Rust session as typed keys. */
    fun paste(text: String) {
        NativeBridge.writeInput(sessionHandle, text.toByteArray(Charsets.UTF_8))
    }

    internal fun update(
        text: String,
        styles: LongArray,
        cursorRow: Int,
        cursorColumn: Int,
    ) {
        screen.lines = text.split('\n')
        screen.styles = styles
        this.cursorRow = cursorRow
        this.cursorColumn = cursorColumn
    }
}
