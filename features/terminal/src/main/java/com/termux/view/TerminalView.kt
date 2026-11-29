package com.termux.view

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.text.InputType
import android.util.AttributeSet
import android.view.GestureDetector
import android.view.KeyEvent
import android.view.Menu
import android.view.MotionEvent
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import com.termux.terminal.NativeBridge
import com.termux.terminal.TerminalEmulator
import com.termux.terminal.TerminalSession
import com.termux.terminal.TextStyle

/**
 * Android surface for a Rust-owned session: draws the published snapshot on a Canvas and forwards touch/keyboard input
 * to the session handle. It owns no terminal parsing.
 */
class TerminalView
@JvmOverloads
constructor(
    context: Context,
    attrs: AttributeSet? = null,
) : View(context, attrs) {
    var mEmulator: TerminalEmulator? = null
        private set

    var mTermSession: TerminalSession? = null
        private set

    val currentSession: TerminalSession?
        get() = mTermSession

    var selectedText: String? = null
        private set

    private var viewClient: TerminalViewClient? = null
    private var cellWidth = 1f
    private var cellHeight = 1f
    private var scrollPx = 0f
    private var blinkCursor = false

    private val textPaint =
        Paint(Paint.ANTI_ALIAS_FLAG).apply {
            typeface = Typeface.MONOSPACE
            textSize = DEFAULT_TEXT_SIZE_PX
        }
    private val fillPaint = Paint()

    private val gestureDetector =
        GestureDetector(
            context,
            object : GestureDetector.SimpleOnGestureListener() {
                override fun onLongPress(e: MotionEvent) {
                    selectWordAt(e)
                    viewClient?.onLongPress(e)
                }

                override fun onSingleTapUp(e: MotionEvent): Boolean {
                    viewClient?.onSingleTapUp(e)
                    return true
                }

                override fun onScroll(
                    e1: MotionEvent?,
                    e2: MotionEvent,
                    distanceX: Float,
                    distanceY: Float,
                ): Boolean {
                    // maxScroll() is negative when the content fits the view;
                    // coerceIn would then get a minimum above its maximum.
                    val max = maxScroll().coerceAtLeast(0f)
                    scrollPx = if (max <= 0f) 0f else (scrollPx - distanceY).coerceIn(-max, 0f)
                    invalidate()
                    return true
                }
            },
        )

    private val pollRunnable =
        object : Runnable {
            override fun run() {
                mTermSession?.pump()
                invalidate()
                removeCallbacks(this)
                postDelayed(this, POLL_INTERVAL_MS)
            }
        }

    init {
        isFocusable = true
        isFocusableInTouchMode = true
        remeasureCells()
    }

    fun setTerminalViewClient(client: TerminalViewClient) {
        viewClient = client
        invalidate()
    }

    fun attachSession(session: TerminalSession) {
        mTermSession = session
        mEmulator = session.emulator
        selectedText = null
        scrollPx = 0f
        resizeToView()
        viewClient?.onEmulatorSet()
        startPolling()
        invalidate()
    }

    fun onScreenUpdated() = invalidate()

    /** Scrolls the visible top row; row 0 returns to the live line. */
    fun setTopRow(row: Int) {
        scrollPx = -(row.coerceAtLeast(0) * cellHeight).toFloat()
        invalidate()
    }

    fun setTextSize(sizePx: Int) {
        textPaint.textSize = sizePx.toFloat().coerceAtLeast(1f)
        remeasureCells()
        resizeToView()
        invalidate()
    }

    fun setTypeface(typeface: Typeface?) {
        textPaint.typeface = typeface ?: Typeface.MONOSPACE
        remeasureCells()
        resizeToView()
        invalidate()
    }

    fun setTerminalCursorBlinkerState(
        start: Boolean,
        blinking: Boolean,
    ) {
        blinkCursor = start && blinking
        invalidate()
    }

    fun onContextMenuClosed(menu: Menu) {
        selectedText = null
        invalidate()
    }

    /** Current visible screen text; no scrollback is exposed by the native snapshot. */
    fun getText(): String = mEmulator?.getTranscriptText().orEmpty()

    fun getColumnAndRow(
        e: MotionEvent,
        @Suppress("UNUSED_PARAMETER") relativeToText: Boolean,
    ): IntArray {
        val emulator = mEmulator
        val column = (e.x / cellWidth).toInt().coerceIn(0, (emulator?.mColumns ?: 1) - 1)
        val row = ((e.y - scrollPx) / cellHeight).toInt().coerceIn(0, (emulator?.mRows ?: 1) - 1)
        return intArrayOf(column, row)
    }

    override fun onSizeChanged(
        width: Int,
        height: Int,
        oldWidth: Int,
        oldHeight: Int,
    ) {
        super.onSizeChanged(width, height, oldWidth, oldHeight)
        resizeToView()
    }

    override fun onAttachedToWindow() {
        super.onAttachedToWindow()
        if (mTermSession != null) startPolling()
    }

    override fun onDetachedFromWindow() {
        removeCallbacks(pollRunnable)
        super.onDetachedFromWindow()
    }

    override fun onDraw(canvas: Canvas) {
        val emulator = mEmulator ?: return
        val colors = emulator.mColors.mCurrentColors
        val background = colors.getOrElse(TextStyle.COLOR_INDEX_BACKGROUND) { Color.BLACK }
        canvas.drawColor(background)

        val lines = emulator.getScreen().lines
        val styles = emulator.getScreen().styles
        val columns = emulator.mColumns.coerceAtLeast(1)
        val ascent = textPaint.fontMetrics.ascent
        lines.forEachIndexed { row, line ->
            val y = row * cellHeight + scrollPx
            if (y + cellHeight < 0f || y > height.toFloat()) return@forEachIndexed
            var start = 0
            while (start < line.length) {
                val style = styles.getOrNull(row * columns + start) ?: 0L
                var end = start + 1
                while (end < line.length && (styles.getOrNull(row * columns + end) ?: 0L) == style) end++
                val effect = style and EFFECT_MASK
                var foreground =
                    decodeColor((style ushr 40) and COLOR_MASK, effect and TRUECOLOR_FOREGROUND != 0L, colors)
                var cellBackground =
                    decodeColor((style ushr 16) and COLOR_MASK, effect and TRUECOLOR_BACKGROUND != 0L, colors)
                if (effect and EFFECT_INVERSE != 0L) {
                    val swap = foreground
                    foreground = cellBackground
                    cellBackground = swap
                }
                if (cellBackground != background) {
                    fillPaint.color = cellBackground
                    canvas.drawRect(start * cellWidth, y, end * cellWidth, y + cellHeight, fillPaint)
                }
                if (effect and EFFECT_HIDDEN == 0L) {
                    textPaint.color = foreground
                    textPaint.isFakeBoldText = effect and EFFECT_BOLD != 0L
                    textPaint.textSkewX = if (effect and EFFECT_ITALIC != 0L) -0.25f else 0f
                    textPaint.isUnderlineText = effect and EFFECT_UNDERLINE != 0L
                    textPaint.isStrikeThruText = effect and EFFECT_STRIKE != 0L
                    canvas.drawText(line, start, end, start * cellWidth, y - ascent, textPaint)
                }
                start = end
            }
        }
        textPaint.isFakeBoldText = false
        textPaint.textSkewX = 0f
        textPaint.isUnderlineText = false
        textPaint.isStrikeThruText = false
        textPaint.color = colors.getOrElse(TextStyle.COLOR_INDEX_FOREGROUND) { Color.WHITE }

        if (!blinkCursor || System.currentTimeMillis() % 1000 >= 500) {
            val x = emulator.cursorColumn.coerceIn(0, columns - 1) * cellWidth
            val y = emulator.cursorRow.coerceIn(0, emulator.mRows - 1) * cellHeight + scrollPx
            fillPaint.color = colors.getOrElse(TextStyle.COLOR_INDEX_CURSOR) { Color.WHITE }
            when (viewClient?.getTerminalCursorStyle() ?: TerminalEmulator.TERMINAL_CURSOR_STYLE_BLOCK) {
                TerminalEmulator.TERMINAL_CURSOR_STYLE_UNDERLINE ->
                    canvas.drawRect(x, y + cellHeight - 2f, x + cellWidth, y + cellHeight, fillPaint)
                TerminalEmulator.TERMINAL_CURSOR_STYLE_BAR -> canvas.drawRect(x, y, x + 2f, y + cellHeight, fillPaint)
                else -> {
                    fillPaint.alpha = 90
                    canvas.drawRect(x, y, x + cellWidth, y + cellHeight, fillPaint)
                    fillPaint.alpha = 255
                }
            }
        }
    }

    override fun onKeyDown(
        keyCode: Int,
        event: KeyEvent?,
    ): Boolean {
        val keyEvent = event ?: return super.onKeyDown(keyCode, event)
        val session = mTermSession ?: return super.onKeyDown(keyCode, event)
        if (viewClient?.onKeyDown(keyCode, keyEvent, session) == true) return true
        if (keyCode == KeyEvent.KEYCODE_BACK && viewClient?.shouldBackButtonBeMappedToEscape() == true) {
            session.write("\u001B")
            return true
        }

        var mode = 0
        if (keyEvent.isShiftPressed) mode = mode or (1 shl 29)
        if (keyEvent.isAltPressed) mode = mode or Int.MIN_VALUE
        if (keyEvent.isCtrlPressed) mode = mode or (1 shl 30)
        if (keyEvent.metaState and KeyEvent.META_NUM_LOCK_ON != 0) mode = mode or (1 shl 28)
        val sequence = NativeBridge.keyCode(keyCode, mode, false, false)
        if (!sequence.isNullOrEmpty()) {
            session.write(sequence)
            return true
        }
        if (keyCode == KeyEvent.KEYCODE_ENTER) {
            session.write("\r")
            return true
        }
        val unicode = keyEvent.getUnicodeChar(0)
        if (unicode > 0) {
            val text =
                when {
                    keyEvent.isCtrlPressed && keyCode in KeyEvent.KEYCODE_A..KeyEvent.KEYCODE_Z ->
                        (keyCode - KeyEvent.KEYCODE_A + 1).toChar().toString()
                    keyEvent.isAltPressed -> "\u001B${unicode.toChar()}"
                    else -> unicode.toChar().toString()
                }
            session.write(text)
            return true
        }
        return super.onKeyDown(keyCode, event)
    }

    override fun onKeyUp(
        keyCode: Int,
        event: KeyEvent?,
    ): Boolean {
        if (event != null && viewClient?.onKeyUp(keyCode, event) == true) return true
        return super.onKeyUp(keyCode, event)
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        if (event.action == MotionEvent.ACTION_DOWN && !isFocused) requestFocus()
        val handled = gestureDetector.onTouchEvent(event)
        return handled || event.actionMasked == MotionEvent.ACTION_DOWN || event.actionMasked == MotionEvent.ACTION_UP
    }

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_ENTER_ACTION
        return object : BaseInputConnection(this, false) {
            override fun commitText(
                text: CharSequence?,
                newCursorPosition: Int,
            ): Boolean {
                val value = text?.toString().orEmpty()
                if (value.isNotEmpty()) mTermSession?.write(value)
                return true
            }

            override fun deleteSurroundingText(
                beforeLength: Int,
                afterLength: Int,
            ): Boolean {
                repeat(beforeLength + afterLength) { mTermSession?.write("\u007F") }
                return true
            }
        }
    }

    private fun selectWordAt(event: MotionEvent) {
        val emulator = mEmulator ?: return
        val position = getColumnAndRow(event, true)
        selectedText = emulator.getScreen().getWordAtLocation(position[0], position[1]).takeIf { it.isNotBlank() }
        viewClient?.copyModeChanged(selectedText != null)
    }

    private fun resizeToView() {
        val session = mTermSession ?: return
        if (width <= 0 || height <= 0) return
        val columns = (width / cellWidth).toInt().coerceAtLeast(1)
        val rows = (height / cellHeight).toInt().coerceAtLeast(1)
        session.resize(columns, rows)
    }

    private fun remeasureCells() {
        val metrics = textPaint.fontMetrics
        cellWidth = textPaint.measureText("M").coerceAtLeast(1f)
        cellHeight = (metrics.descent - metrics.ascent).coerceAtLeast(1f)
    }

    private fun maxScroll(): Float = (mEmulator?.getScreen()?.lines?.size ?: 0) * cellHeight - height

    private fun startPolling() {
        removeCallbacks(pollRunnable)
        postDelayed(pollRunnable, POLL_INTERVAL_MS)
    }

    private fun decodeColor(
        value: Long,
        truecolor: Boolean,
        colors: IntArray,
    ): Int =
        if (truecolor) {
            value.toInt() or (0xFF shl 24)
        } else {
            colors.getOrElse(value.toInt()) { colors.getOrElse(TextStyle.COLOR_INDEX_FOREGROUND) { Color.WHITE } }
        }

    private companion object {
        const val DEFAULT_TEXT_SIZE_PX = 28f
        const val POLL_INTERVAL_MS = 33L
        const val EFFECT_MASK = 0x7ffL
        const val EFFECT_BOLD = 1L
        const val EFFECT_ITALIC = 2L
        const val EFFECT_UNDERLINE = 4L
        const val EFFECT_INVERSE = 16L
        const val EFFECT_HIDDEN = 32L
        const val EFFECT_STRIKE = 64L
        const val TRUECOLOR_FOREGROUND = 512L
        const val TRUECOLOR_BACKGROUND = 1024L
        const val COLOR_MASK = 0xffffffL
    }
}
