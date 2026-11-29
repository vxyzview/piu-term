package com.piuterm.terminal

import android.view.KeyEvent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.drawText
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.piuterm.bridge.PiuTermNative
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private const val DEFAULT_COLUMNS = 80
private const val DEFAULT_ROWS = 24
private const val POLL_INTERVAL_MS = 16L

// Effect bits from Termux TextStyle, mirrored by the Rust grid's `cell_style`.
private const val EFFECT_BOLD = 1L
private const val EFFECT_ITALIC = 2L
private const val EFFECT_UNDERLINE = 4L
private const val EFFECT_INVERSE = 16L
private const val EFFECT_HIDDEN = 32L
private const val EFFECT_STRIKE = 64L
private const val TRUECOLOR_FOREGROUND = 1L shl 9
private const val TRUECOLOR_BACKGROUND = 1L shl 10

// Material-toned ANSI palette for indexes 0-15. Default cells (256/257) keep
// the Material 3 theme colors as their fallback.
private val ANSI_16 =
    intArrayOf(
        0xFF000000.toInt(),
        0xFFE57373.toInt(),
        0xFF81C784.toInt(),
        0xFFFFD54F.toInt(),
        0xFF64B5F6.toInt(),
        0xFFBA68C8.toInt(),
        0xFF4DD0E1.toInt(),
        0xFFE0E0E0.toInt(),
        0xFF9E9E9E.toInt(),
        0xFFFF8A80.toInt(),
        0xFFA5D6A7.toInt(),
        0xFFFFE082.toInt(),
        0xFF82B1FF.toInt(),
        0xFFF48FB1.toInt(),
        0xFF80DEEA.toInt(),
        0xFFFFFFFF.toInt(),
    )
private val CUBE_LEVELS = intArrayOf(0, 95, 135, 175, 215, 255)

private fun ansiColor(index: Int): Int? =
    when (index) {
        in 0..15 -> ANSI_16[index]
        in 16..231 -> {
            val c = index - 16
            val r = CUBE_LEVELS[c / 36]
            val g = CUBE_LEVELS[(c / 6) % 6]
            val b = CUBE_LEVELS[c % 6]
            (0xff shl 24) or (r shl 16) or (g shl 8) or b
        }
        in 232..255 -> {
            val v = 8 + (index - 232) * 10
            (0xff shl 24) or (v shl 16) or (v shl 8) or v
        }
        else -> null
    }

private fun resolvedColor(value: Long, truecolor: Boolean): Int? =
    if (truecolor) {
        value.toInt() or (0xff shl 24)
    } else {
        ansiColor(value.toInt())
    }

private data class CellPaint(val fore: Int, val back: Int, val effect: Long)

private fun cellPaint(style: Long, colorScheme: ColorScheme): CellPaint {
    val effect = style and 0x7ffL
    var fore = resolvedColor((style ushr 40) and 0xffffffL, effect and TRUECOLOR_FOREGROUND != 0L)
    var back = resolvedColor((style ushr 16) and 0xffffffL, effect and TRUECOLOR_BACKGROUND != 0L)
    if (effect and EFFECT_INVERSE != 0L) {
        val swap = fore
        fore = back
        back = swap
    }
    return CellPaint(
        fore = fore ?: colorScheme.onBackground.toArgb(),
        back = back ?: colorScheme.background.toArgb(),
        effect = effect,
    )
}

private data class TerminalSnapshot(
    val row: Int,
    val col: Int,
    val title: String,
    val screen: String,
    val styles: LongArray,
)

private fun parseSnapshot(json: String): TerminalSnapshot? =
    runCatching {
        val obj = JSONObject(json)
        TerminalSnapshot(
            row = obj.optInt("row"),
            col = obj.optInt("col"),
            title = obj.optString("title"),
            screen = obj.optString("screen"),
            styles =
                obj.optJSONArray("styles")?.let { array ->
                    LongArray(array.length()) { index -> array.optLong(index) }
                } ?: LongArray(0),
        )
    }
        .getOrNull()

/**
 * Renders a Rust-owned terminal session. Kotlin only draws snapshots and forwards input bytes; the VT parser, grid
 * and PTY live in Rust.
 */
@Composable
fun RustTerminalView(
    shell: String = "/system/bin/sh",
    fontSizeSp: Float = 14f,
    modifier: Modifier = Modifier,
) {
    var sessionHandle by remember { mutableStateOf(0L) }
    var snapshot by remember { mutableStateOf(TerminalSnapshot(0, 0, "", "", LongArray(0))) }
    var canvasSize by remember { mutableStateOf(IntSize.Zero) }
    var scrollPx by remember { mutableStateOf(0f) }
    var imeText by remember { mutableStateOf("") }

    val focusRequester = remember { FocusRequester() }
    val scope = rememberCoroutineScope()
    val textMeasurer = rememberTextMeasurer()
    val colorScheme = MaterialTheme.colorScheme
    val textStyle =
        remember(colorScheme, fontSizeSp) {
            TextStyle(
                fontFamily = FontFamily.Monospace,
                fontSize = fontSizeSp.sp,
                color = colorScheme.onBackground,
            )
        }
    val cellSize =
        remember(textMeasurer, textStyle) {
            val size = textMeasurer.measure("M", style = textStyle).size
            IntSize(size.width.coerceAtLeast(1), size.height.coerceAtLeast(1))
        }
    val cellWidth = cellSize.width.toFloat()
    val cellHeight = cellSize.height.toFloat()
    val lines = remember(snapshot.screen) { snapshot.screen.split('\n') }

    DisposableEffect(shell) {
        val handle = PiuTermNative.createSession(shell, DEFAULT_COLUMNS, DEFAULT_ROWS)
        sessionHandle = handle
        onDispose { PiuTermNative.closeSession(handle) }
    }

    val columns = if (canvasSize.width > 0) (canvasSize.width / cellWidth).toInt().coerceAtLeast(1) else DEFAULT_COLUMNS
    val rows = if (canvasSize.height > 0) (canvasSize.height / cellHeight).toInt().coerceAtLeast(1) else DEFAULT_ROWS

    LaunchedEffect(sessionHandle, columns, rows) {
        if (sessionHandle == 0L) return@LaunchedEffect
        withContext(Dispatchers.IO) { PiuTermNative.resizeTerminal(sessionHandle, columns, rows) }
    }

    LaunchedEffect(sessionHandle) {
        if (sessionHandle == 0L) return@LaunchedEffect
        while (isActive) {
            val next =
                withContext(Dispatchers.IO) {
                    // Rust drains PTY output into its own grid; the returned bytes are already accounted for.
                    PiuTermNative.readOutput(sessionHandle)
                    PiuTermNative.sessionSnapshot(sessionHandle)?.let(::parseSnapshot)
                }
            if (next != null) snapshot = next
            delay(POLL_INTERVAL_MS)
        }
    }

    fun send(text: String) {
        if (text.isEmpty() || sessionHandle == 0L) return
        val bytes = text.toByteArray(Charsets.UTF_8)
        scope.launch { withContext(Dispatchers.IO) { PiuTermNative.writeInput(sessionHandle, bytes) } }
    }

    Box(modifier.fillMaxSize()) {
        Canvas(
            modifier =
                Modifier
                    .fillMaxSize()
                    .onSizeChanged { canvasSize = it }
                    .pointerInput(Unit) { detectTapGestures { focusRequester.requestFocus() } }
                    .pointerInput(snapshot.screen, cellHeight) {
                        detectDragGestures { _, dragAmount ->
                            val maxScroll = (lines.size * cellHeight - canvasSize.height).coerceAtLeast(0f)
                            scrollPx = (scrollPx + dragAmount.y).coerceIn(-maxScroll, 0f)
                        }
                    },
        ) {
            drawRect(color = colorScheme.background)
            val styles = snapshot.styles
            val gridCols = if (styles.isEmpty() || lines.isEmpty()) 0 else styles.size / lines.size
            val defaultBackground = colorScheme.background.toArgb()
            lines.forEachIndexed { row, line ->
                val y = row * cellHeight + scrollPx
                val cellsInRow = minOf(line.length, gridCols)
                if (gridCols == 0 || cellsInRow == 0) {
                    drawText(
                        textMeasurer = textMeasurer,
                        text = line,
                        topLeft = Offset(0f, y),
                        style = textStyle,
                        overflow = TextOverflow.Clip,
                        softWrap = false,
                        maxLines = 1,
                    )
                    return@forEachIndexed
                }
                val rowOffset = row * gridCols
                // Glyphs are indexed by rendered position; wide/combining glyphs
                // can shift that index, so styles are best-effort for those rows.
                var start = 0
                while (start < cellsInRow) {
                    val raw = styles[rowOffset + start]
                    var end = start + 1
                    while (end < cellsInRow && styles[rowOffset + end] == raw) end++
                    val paint = cellPaint(raw, colorScheme)
                    if (paint.back != defaultBackground) {
                        drawRect(
                            color = Color(paint.back),
                            topLeft = Offset(start * cellWidth, y),
                            size = Size((end - start) * cellWidth, cellHeight),
                        )
                    }
                    if (paint.effect and EFFECT_HIDDEN == 0L) {
                        val decoration =
                            when {
                                paint.effect and EFFECT_UNDERLINE != 0L &&
                                    paint.effect and EFFECT_STRIKE != 0L ->
                                    TextDecoration.Underline + TextDecoration.LineThrough
                                paint.effect and EFFECT_UNDERLINE != 0L -> TextDecoration.Underline
                                paint.effect and EFFECT_STRIKE != 0L -> TextDecoration.LineThrough
                                else -> null
                            }
                        val runStyle =
                            textStyle.copy(
                                color = Color(paint.fore),
                                fontWeight =
                                    if (paint.effect and EFFECT_BOLD != 0L) FontWeight.Bold else FontWeight.Normal,
                                fontStyle =
                                    if (paint.effect and EFFECT_ITALIC != 0L) FontStyle.Italic else FontStyle.Normal,
                                textDecoration = decoration,
                            )
                        drawText(
                            textMeasurer = textMeasurer,
                            text = line.substring(start, end),
                            topLeft = Offset(start * cellWidth, y),
                            style = runStyle,
                            overflow = TextOverflow.Clip,
                            softWrap = false,
                            maxLines = 1,
                        )
                    }
                    start = end
                }
            }
            drawRect(
                color = colorScheme.primary.copy(alpha = 0.35f),
                topLeft =
                    Offset(
                        snapshot.col.coerceIn(0, columns - 1) * cellWidth,
                        snapshot.row.coerceIn(0, rows - 1) * cellHeight + scrollPx,
                    ),
                size = Size(cellWidth, cellHeight),
            )
        }

        // Tiny transparent field keeps the soft keyboard connected; printable characters arrive as text changes.
        BasicTextField(
            value = imeText,
            onValueChange = { value ->
                if (value.isNotEmpty()) {
                    send(value)
                    imeText = ""
                }
            },
            modifier =
                Modifier
                    .size(1.dp)
                    .alpha(0f)
                    .focusRequester(focusRequester)
                    .onKeyEvent { event ->
                        if (event.type != KeyEventType.KeyDown) return@onKeyEvent false
                        val code = event.nativeKeyEvent.keyCode
                        var mode = 0
                        if (event.nativeKeyEvent.isShiftPressed) mode = mode or (1 shl 29)
                        if (event.nativeKeyEvent.isAltPressed) mode = mode or Int.MIN_VALUE
                        if (event.nativeKeyEvent.isCtrlPressed) mode = mode or (1 shl 30)
                        if (event.nativeKeyEvent.metaState and KeyEvent.META_NUM_LOCK_ON != 0) {
                            mode = mode or (1 shl 28)
                        }
                        // shortcut: cursor/keypad application modes are not in the snapshot; normal-mode sequences only.
                        val special =
                            when (code) {
                                KeyEvent.KEYCODE_DPAD_UP,
                                KeyEvent.KEYCODE_DPAD_DOWN,
                                KeyEvent.KEYCODE_DPAD_LEFT,
                                KeyEvent.KEYCODE_DPAD_RIGHT,
                                KeyEvent.KEYCODE_MOVE_HOME,
                                KeyEvent.KEYCODE_MOVE_END,
                                KeyEvent.KEYCODE_TAB,
                                KeyEvent.KEYCODE_ENTER,
                                KeyEvent.KEYCODE_DEL,
                                KeyEvent.KEYCODE_FORWARD_DEL,
                                KeyEvent.KEYCODE_ESCAPE,
                                KeyEvent.KEYCODE_PAGE_UP,
                                KeyEvent.KEYCODE_PAGE_DOWN,
                                in KeyEvent.KEYCODE_F1..KeyEvent.KEYCODE_F12 -> true

                                else -> false
                            }
                        if (special) {
                            val sequence = PiuTermNative.keyCode(code, mode, false, false)
                            if (!sequence.isNullOrEmpty()) {
                                send(sequence)
                                return@onKeyEvent true
                            }
                        }
                        if (event.nativeKeyEvent.isCtrlPressed &&
                            !event.nativeKeyEvent.isAltPressed &&
                            code in KeyEvent.KEYCODE_A..KeyEvent.KEYCODE_Z
                        ) {
                            send((code - KeyEvent.KEYCODE_A + 1).toChar().toString())
                            return@onKeyEvent true
                        }
                        false
                    },
            textStyle = TextStyle(color = Color.Transparent),
            cursorBrush = SolidColor(Color.Transparent),
        )
    }
}
