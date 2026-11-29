package com.termux.view

import android.view.KeyEvent
import android.view.MotionEvent
import com.termux.terminal.TerminalSession

/** Callbacks the view delivers to `TerminalBackEnd`; signatures mirror the old Termux interface. */
interface TerminalViewClient {
    fun onScale(scale: Float): Float

    fun onSingleTapUp(e: MotionEvent)

    fun shouldBackButtonBeMappedToEscape(): Boolean

    fun shouldEnforceCharBasedInput(): Boolean

    fun shouldUseCtrlSpaceWorkaround(): Boolean

    fun isTerminalViewSelected(): Boolean

    fun copyModeChanged(copyMode: Boolean)

    fun getTerminalCursorStyle(): Int

    fun onKeyDown(
        keyCode: Int,
        e: KeyEvent,
        session: TerminalSession,
    ): Boolean

    fun onKeyUp(
        keyCode: Int,
        e: KeyEvent,
    ): Boolean

    fun onLongPress(event: MotionEvent): Boolean

    fun readControlKey(): Boolean

    fun readAltKey(): Boolean

    fun readShiftKey(): Boolean

    fun readFnKey(): Boolean

    fun onCodePoint(
        codePoint: Int,
        ctrlDown: Boolean,
        session: TerminalSession,
    ): Boolean

    fun onEmulatorSet()
}
