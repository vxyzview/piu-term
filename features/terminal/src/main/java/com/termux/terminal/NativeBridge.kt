package com.termux.terminal

import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method

/**
 * Reflection shim for the JNI object declared in :app (`com.piuterm.bridge.PiuTermNative`). :features:terminal cannot
 * depend on :app, and the native symbols are named after that class, so the calls must go through it rather than a
 * second set of `external` declarations. No terminal logic lives here: every method is a straight pass-through to Rust.
 */
internal object NativeBridge {
    private val bridge: Class<*> = Class.forName("com.piuterm.bridge.PiuTermNative")
    private val intType = Int::class.javaPrimitiveType!!
    private val longType = Long::class.javaPrimitiveType!!
    private val booleanType = Boolean::class.javaPrimitiveType!!
    private val stringType = String::class.java

    private fun method(name: String, vararg types: Class<*>): Method = bridge.getMethod(name, *types)

    /** JNI throws from Rust as a checked exception; unwrap so callers see the real cause. */
    private fun invoke(method: Method, vararg args: Any?): Any? =
        try {
            method.invoke(null, *args)
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }

    private val createSessionMethod =
        method("createSessionWithCommand", String::class.java, String::class.java, String::class.java, intType, intType)
    private val writeInputMethod = method("writeInput", longType, ByteArray::class.java)
    private val readOutputMethod = method("readOutput", longType)
    private val resizeTerminalMethod = method("resizeTerminal", longType, intType, intType)
    private val getSessionStateMethod = method("getSessionState", longType)
    private val sessionSnapshotMethod = method("sessionSnapshot", longType)
    private val closeSessionMethod = method("closeSession", longType)
    private val keyCodeMethod = method("keyCode", intType, intType, booleanType, booleanType)
    private val verifyRootfsMethod = method("verifyRootfs", stringType, stringType)
    private val installRootfsMethod = method("installRootfs", stringType, stringType, stringType)
    private val isRootfsInstalledMethod = method("isRootfsInstalled", stringType, stringType)
    private val createBackupMethod = method("createBackup", stringType, stringType, stringType)
    private val restoreBackupMethod = method("restoreBackup", stringType, stringType, stringType)

    fun createSession(
        shell: String,
        command: String,
        cwd: String,
        columns: Int,
        rows: Int,
    ): Long = createSessionMethod.invoke(null, shell, command, cwd, columns, rows) as Long

    fun createSession(shell: String, columns: Int, rows: Int): Long = createSession(shell, "", "", columns, rows)

    fun writeInput(handle: Long, data: ByteArray): Boolean = writeInputMethod.invoke(null, handle, data) as Boolean

    fun readOutput(handle: Long): ByteArray = readOutputMethod.invoke(null, handle) as? ByteArray ?: ByteArray(0)

    fun resizeTerminal(handle: Long, columns: Int, rows: Int): Boolean =
        resizeTerminalMethod.invoke(null, handle, columns, rows) as Boolean

    fun getSessionState(handle: Long): String? = getSessionStateMethod.invoke(null, handle) as? String

    fun sessionSnapshot(handle: Long): String? = sessionSnapshotMethod.invoke(null, handle) as? String

    fun closeSession(handle: Long): Boolean = closeSessionMethod.invoke(null, handle) as Boolean

    fun keyCode(keyCode: Int, mode: Int, cursorApp: Boolean, keypadApplication: Boolean): String? =
        keyCodeMethod.invoke(null, keyCode, mode, cursorApp, keypadApplication) as? String

    fun verifyRootfs(
        archive: String,
        expectedSha256: String,
    ): Boolean = invoke(verifyRootfsMethod, archive, expectedSha256) as Boolean

    fun installRootfs(
        archive: String,
        manifest: String,
        destination: String,
    ): Boolean = invoke(installRootfsMethod, archive, manifest, destination) as Boolean

    fun isRootfsInstalled(
        manifest: String,
        destination: String,
    ): Boolean = invoke(isRootfsInstalledMethod, manifest, destination) as Boolean

    fun createBackup(
        source: String,
        destination: String,
        passphrase: String,
    ): Boolean = invoke(createBackupMethod, source, destination, passphrase) as Boolean

    fun restoreBackup(
        archive: String,
        destination: String,
        passphrase: String,
    ): Boolean = invoke(restoreBackupMethod, archive, destination, passphrase) as Boolean
}
