package com.piuterm.terminal

import android.content.Context
import android.graphics.Color
import android.os.Handler
import android.os.HandlerThread
import android.text.InputType
import android.util.AttributeSet
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import com.piuterm.bridge.PiuTermNative
import com.piuterm.render.RenderNative
import org.json.JSONObject

/**
 * Thin Android adapter for the Rust render thread. Kotlin only reports surface
 * state, owns a standalone shell session and forwards input bytes; VT parsing,
 * damage, scene generation and framebuffer production all happen in Rust.
 *
 * The session is standalone (/system/bin/sh), so this view is groundwork only:
 * it must be attached to the app's sandbox/rootfs session before the opt-in
 * flag is enabled. It is not wired into TerminalScreen in shipped builds.
 */
class PiuTermSurfaceView
    @JvmOverloads
    constructor(
        context: Context,
        attrs: AttributeSet? = null,
    ) : SurfaceView(context, attrs), SurfaceHolder.Callback {
        private var sessionHandle = 0L
        private var surface: Surface? = null

        private val requestThread = HandlerThread("piuterm-render-request").apply { start() }
        private val requestHandler = Handler(requestThread.looper)
        private val frameRequest =
            object : Runnable {
                override fun run() {
                    if (surface?.isValid == true) RenderNative.requestRender()
                    requestHandler.postDelayed(this, FRAME_INTERVAL_MS)
                }
            }

        init {
            holder.addCallback(this)
            isFocusable = true
            isFocusableInTouchMode = true
        }

        override fun onAttachedToWindow() {
            super.onAttachedToWindow()
            if (sessionHandle == 0L) {
                sessionHandle = PiuTermNative.createSession("/system/bin/sh", 80, 24)
            }
            requestHandler.post(frameRequest)
        }

        override fun onDetachedFromWindow() {
            requestHandler.removeCallbacks(frameRequest)
            requestThread.quitSafely()
            RenderNative.onRenderLifecycleChanged("paused")
            RenderNative.destroyRenderSurface()
            if (sessionHandle != 0L) {
                PiuTermNative.closeSession(sessionHandle)
                sessionHandle = 0L
            }
            surface = null
            super.onDetachedFromWindow()
        }

        override fun surfaceCreated(holder: SurfaceHolder) {
            if (sessionHandle == 0L || !RenderNative.createRenderSurface(holder.surface)) return
            surface = holder.surface
            val config =
                JSONObject()
                    .put("sessionHandle", sessionHandle)
                    .put("fontSizeSp", FONT_SIZE_SP)
            RenderNative.setRenderConfiguration(config.toString())
            RenderNative.setFontConfiguration(
                JSONObject().put("family", "monospace").put("sizeSp", FONT_SIZE_SP).toString(),
            )
            RenderNative.setTerminalTheme(
                JSONObject()
                    .put("foreground", Color.WHITE)
                    .put("background", Color.BLACK)
                    .put("cursor", Color.WHITE)
                    .toString(),
            )
            RenderNative.onRenderLifecycleChanged("resumed")
        }

        override fun surfaceChanged(
            holder: SurfaceHolder,
            format: Int,
            width: Int,
            height: Int,
        ) {
            if (surface == null) return
            RenderNative.resizeRenderSurface(width, height, resources.displayMetrics.density)
            RenderNative.requestRender()
        }

        override fun surfaceDestroyed(holder: SurfaceHolder) {
            RenderNative.onRenderLifecycleChanged("paused")
            RenderNative.destroyRenderSurface()
            surface = null
        }

        override fun onKeyDown(keyCode: Int, event: KeyEvent?): Boolean {
            if (event == null || sessionHandle == 0L) return super.onKeyDown(keyCode, event)
            val unicode = event.unicodeChar
            if (
                unicode != 0 &&
                !event.isCtrlPressed &&
                !event.isAltPressed &&
                !event.isMetaPressed
            ) {
                send(unicode.toChar().toString())
                return true
            }
            var mode = 0
            if (event.isShiftPressed) mode = mode or (1 shl 29)
            if (event.isAltPressed) mode = mode or Int.MIN_VALUE
            if (event.isCtrlPressed) mode = mode or (1 shl 30)
            if (event.metaState and KeyEvent.META_NUM_LOCK_ON != 0) mode = mode or (1 shl 28)
            // shortcut: cursor/keypad application modes are not in the snapshot; normal-mode sequences only.
            val sequence = PiuTermNative.keyCode(keyCode, mode, false, false)
            if (!sequence.isNullOrEmpty()) {
                send(sequence)
                return true
            }
            return super.onKeyDown(keyCode, event)
        }

        override fun onTouchEvent(event: MotionEvent): Boolean {
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN -> {
                    requestFocus()
                    (context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager)
                        ?.showSoftInput(this, 0)
                    sendMouse(0, event.x, event.y)
                }
                MotionEvent.ACTION_MOVE -> sendMouse(32, event.x, event.y)
                MotionEvent.ACTION_UP,
                MotionEvent.ACTION_CANCEL,
                -> sendMouse(3, event.x, event.y)
            }
            return true
        }

        override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
            outAttrs.inputType =
                InputType.TYPE_CLASS_TEXT or
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
                InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI
            return object : BaseInputConnection(this, false) {
                override fun commitText(
                    text: CharSequence?,
                    newCursorPosition: Int,
                ): Boolean {
                    if (!text.isNullOrEmpty()) send(text.toString())
                    return true
                }
            }
        }

        private fun send(text: String) {
            if (sessionHandle == 0L) return
            PiuTermNative.writeInput(sessionHandle, text.toByteArray(Charsets.UTF_8))
        }

        /** X10 mouse encoding; cell size comes from the renderer's real metrics. */
        private fun sendMouse(button: Int, x: Float, y: Float) {
            if (sessionHandle == 0L) return
            val stats = RenderNative.getRenderStatistics() ?: return
            val metrics = JSONObject(stats)
            val cellWidth = metrics.optDouble("cellWidth", 8.0).toFloat().coerceAtLeast(1f)
            val cellHeight = metrics.optDouble("cellHeight", 16.0).toFloat().coerceAtLeast(1f)
            val column = (x / cellWidth).toInt() + 1
            val row = (y / cellHeight).toInt() + 1
            if (column in 1..223 && row in 1..223) {
                send(
                    "\u001b[M${(button + 32).toChar()}${(column + 32).toChar()}${(row + 32).toChar()}",
                )
            }
        }

        private companion object {
            const val FRAME_INTERVAL_MS = 16L
            const val FONT_SIZE_SP = 14.0
        }
    }
