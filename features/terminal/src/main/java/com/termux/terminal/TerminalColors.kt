package com.termux.terminal

import android.graphics.Color
import java.util.Properties

/** Process-wide palette assembled from the theme's terminal color properties. */
class ColorScheme internal constructor() {
    internal val colors = mutableMapOf<Int, Int>()

    fun updateWith(properties: Properties) {
        colors.clear()
        properties.stringPropertyNames().forEach { key ->
            val index =
                when {
                    key == "foreground" -> TextStyle.COLOR_INDEX_FOREGROUND
                    key == "background" -> TextStyle.COLOR_INDEX_BACKGROUND
                    key == "cursor" -> TextStyle.COLOR_INDEX_CURSOR
                    key.startsWith("color") -> key.removePrefix("color").toIntOrNull()
                    else -> null
                }
            if (index != null && index in 0..TextStyle.COLOR_INDEX_CURSOR) {
                runCatching { Color.parseColor(properties.getProperty(key)) }
                    .getOrNull()
                    ?.let { colors[index] = it }
            }
        }
    }

    internal fun colorAt(index: Int, fallback: Int): Int = colors[index] ?: fallback
}

/** Color table consumed by the renderer; indexes match [TextStyle]. */
class TerminalColors {
    companion object {
        val COLOR_SCHEME = ColorScheme()

        private val DEFAULT_PALETTE =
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
        private const val DEFAULT_FOREGROUND = 0xFFE0E0E0.toInt()
        private const val DEFAULT_BACKGROUND = 0xFF000000.toInt()
        private const val DEFAULT_CURSOR = 0xFFE0E0E0.toInt()
    }

    val mCurrentColors = IntArray(TextStyle.COLOR_INDEX_CURSOR + 1)

    init {
        reset()
    }

    fun reset() {
        for (index in 0 until 16) {
            mCurrentColors[index] = COLOR_SCHEME.colorAt(index, DEFAULT_PALETTE[index])
        }
        for (index in 16..255) {
            val value =
                when (index) {
                    in 16..231 -> {
                        val cube = index - 16
                        val r = CUBE_LEVELS[cube / 36]
                        val g = CUBE_LEVELS[(cube / 6) % 6]
                        val b = CUBE_LEVELS[cube % 6]
                        (0xFF shl 24) or (r shl 16) or (g shl 8) or b
                    }
                    else -> {
                        val gray = 8 + (index - 232) * 10
                        (0xFF shl 24) or (gray shl 16) or (gray shl 8) or gray
                    }
                }
            mCurrentColors[index] = COLOR_SCHEME.colorAt(index, value)
        }
        mCurrentColors[TextStyle.COLOR_INDEX_FOREGROUND] =
            COLOR_SCHEME.colorAt(TextStyle.COLOR_INDEX_FOREGROUND, DEFAULT_FOREGROUND)
        mCurrentColors[TextStyle.COLOR_INDEX_BACKGROUND] =
            COLOR_SCHEME.colorAt(TextStyle.COLOR_INDEX_BACKGROUND, DEFAULT_BACKGROUND)
        mCurrentColors[TextStyle.COLOR_INDEX_CURSOR] =
            COLOR_SCHEME.colorAt(TextStyle.COLOR_INDEX_CURSOR, DEFAULT_CURSOR)
    }
}
