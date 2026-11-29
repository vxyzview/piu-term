package com.xyzterm.bridge

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

private const val MARKER = "xyzterm-jni"

// importSessions does not return the handles it allocates, so a bounded probe
// is the only way to close them through this JNI surface.
private const val SESSION_HANDLE_PROBE_LIMIT = 512

private fun cacheDir(): File = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir

/**
 * Device-like smoke test for the Rust JNI library. Exercises the real native session/PTY path on the host shell; it
 * does not require a guest rootfs.
 */
@RunWith(AndroidJUnit4::class)
class XyztermNativeSmokeTest {
    @Test
    fun jniSessionRoundTrip() {
        assertTrue(XyztermNative.initialize())
        val handle = XyztermNative.createSession("/system/bin/sh", 80, 24)
        assertTrue("createSession returned $handle", handle > 0)
        try {
            assertTrue(XyztermNative.writeInput(handle, "printf xyzterm-jni\n".toByteArray()))

            var output = ""
            var snapshot = ""
            var seen = false
            for (attempt in 0 until 50) {
                output += XyztermNative.readOutput(handle).toString(Charsets.UTF_8)
                snapshot = XyztermNative.sessionSnapshot(handle).orEmpty()
                if (output.contains(MARKER) || snapshot.contains(MARKER)) {
                    seen = true
                    break
                }
                Thread.sleep(100)
            }
            assertTrue("marker missing: output=$output snapshot=$snapshot", seen)

            assertTrue(XyztermNative.resizeTerminal(handle, 100, 30))
            assertTrue(
                "unexpected session state: ${XyztermNative.getSessionState(handle)}",
                XyztermNative.getSessionState(handle) in setOf("running", "exited"),
            )
        } finally {
            XyztermNative.closeSession(handle)
            XyztermNative.shutdown()
        }
    }

    @Test
    fun verifyRootfsRejectsCorruptArchive() {
        assertTrue(XyztermNative.initialize())
        val file = File(cacheDir(), "rootfs-smoke.bin")
        val original = "integrity-check-payload".toByteArray()
        val digest =
            MessageDigest.getInstance("SHA-256").digest(original).joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }
        file.writeBytes(original)
        try {
            assertTrue(XyztermNative.verifyRootfs(file.absolutePath, digest))
            file.writeBytes("corrupted-payload".toByteArray())
            assertFalse(XyztermNative.verifyRootfs(file.absolutePath, digest))
        } finally {
            file.delete()
            XyztermNative.shutdown()
        }
    }

    @Test
    fun sessionPersistenceRoundTrip() {
        assertTrue(XyztermNative.initialize())
        val handle = XyztermNative.createSession("/system/bin/sh", 80, 24)
        assertTrue("createSession returned $handle", handle > 0)
        try {
            assertTrue(XyztermNative.writeInput(handle, "printf xyzterm-persist\n".toByteArray()))
            val exported = XyztermNative.exportSessions()
            assertTrue(
                "exported sessions miss the shell: $exported",
                exported.contains("/system/bin/sh"),
            )
            assertTrue(
                "importSessions returned no sessions",
                XyztermNative.importSessions(exported) >= 1,
            )

            var aliasSnapshot = ""
            for (attempt in 0 until 50) {
                XyztermNative.readOutput(handle)
                aliasSnapshot = XyztermNative.getTerminalSnapshot(handle).orEmpty()
                if (aliasSnapshot.contains("xyzterm-persist")) break
                Thread.sleep(100)
            }
            assertTrue(
                "alias snapshot missed the text: $aliasSnapshot",
                aliasSnapshot.contains("xyzterm-persist"),
            )
            assertNull("bad handle has a state", XyztermNative.getSessionState(Long.MAX_VALUE))
        } finally {
            closeAllLiveSessions()
            XyztermNative.shutdown()
        }
    }

    @Test
    fun backupRoundTripAndWrongPassphrase() {
        assertTrue(XyztermNative.initialize())
        val sourceDir = File(cacheDir(), "xyzterm-backup-source")
        val restoredDir = File(cacheDir(), "xyzterm-backup-restored")
        val wrongPassDir = File(cacheDir(), "xyzterm-backup-wrong-pass")
        val archive = File(cacheDir(), "xyzterm-backup.bak")
        val payload = "xyzterm-backup-payload".toByteArray()
        try {
            sourceDir.mkdirs()
            File(sourceDir, "note.txt").writeBytes(payload)
            assertTrue(
                "createBackup failed",
                XyztermNative.createBackup(
                    sourceDir.absolutePath,
                    archive.absolutePath,
                    "right-passphrase",
                ),
            )
            assertTrue(
                "restoreBackup failed",
                XyztermNative.restoreBackup(
                    archive.absolutePath,
                    restoredDir.absolutePath,
                    "right-passphrase",
                ),
            )
            assertArrayEquals(
                "restored bytes differ",
                payload,
                File(restoredDir, "note.txt").readBytes(),
            )

            // The JNI entry point throws IOException after returning false.
            val wrongPassphraseRejected =
                try {
                    !XyztermNative.restoreBackup(
                        archive.absolutePath,
                        wrongPassDir.absolutePath,
                        "wrong-passphrase",
                    )
                } catch (error: IOException) {
                    true
                }
            assertTrue("wrong passphrase was accepted", wrongPassphraseRejected)
        } finally {
            archive.delete()
            sourceDir.deleteRecursively()
            restoredDir.deleteRecursively()
            wrongPassDir.deleteRecursively()
            XyztermNative.shutdown()
        }
    }

    @Test
    fun installRootfsFromSyntheticPackage() {
        assertTrue(XyztermNative.initialize())
        val archive = File(cacheDir(), "xyzterm-rootfs-smoke.zip")
        val destination = File(cacheDir(), "xyzterm-rootfs-smoke-installed")
        val entryName = "usr/hello.txt"
        val payload = "rootfs-fixture".toByteArray()
        val manifest = "B\t${payload.size}\nD\tusr\t493\nF\t$entryName\t420\t${payload.size}\n"
        try {
            ZipOutputStream(archive.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry(entryName))
                zip.write(payload)
                zip.closeEntry()
            }
            assertFalse(
                "empty destination reported installed",
                XyztermNative.isRootfsInstalled(manifest, destination.absolutePath),
            )
            assertTrue(
                "installRootfs failed",
                XyztermNative.installRootfs(
                    archive.absolutePath,
                    manifest,
                    destination.absolutePath,
                ),
            )
            assertTrue(
                "installed tree is incomplete",
                XyztermNative.isRootfsInstalled(manifest, destination.absolutePath),
            )
            assertArrayEquals(payload, File(destination, entryName).readBytes())
        } finally {
            destination.deleteRecursively()
            archive.delete()
            XyztermNative.shutdown()
        }
    }

    @Test
    fun terminalGridSnapshotRoundTrip() {
        assertTrue(XyztermNative.initialize())
        val handle = XyztermNative.createTerminal(80, 24)
        assertTrue("createTerminal returned $handle", handle > 0)
        val marker = "xyzterm-grid"
        try {
            assertTrue(XyztermNative.appendTerminal(handle, marker.toByteArray()))
            val snapshot = XyztermNative.terminalSnapshot(handle).orEmpty()
            assertTrue("marker missing from snapshot: $snapshot", snapshot.contains(marker))
            assertTrue("screen missing from snapshot: $snapshot", snapshot.contains("\"screen\""))
        } finally {
            assertTrue("closeTerminal failed", XyztermNative.closeTerminal(handle))
            XyztermNative.shutdown()
        }
    }

    private fun closeAllLiveSessions() {
        for (value in 1..SESSION_HANDLE_PROBE_LIMIT) {
            val handle = value.toLong()
            if (XyztermNative.getSessionState(handle) != null) {
                XyztermNative.closeSession(handle)
            }
        }
    }
}
