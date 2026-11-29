package com.piuterm.bridge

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

private const val MARKER = "piuterm-jni"

// importSessions does not return the handles it allocates, so a bounded probe
// is the only way to close them through this JNI surface.
private const val SESSION_HANDLE_PROBE_LIMIT = 512

private fun cacheDir(): File = InstrumentationRegistry.getInstrumentation().targetContext.cacheDir

/**
 * Device-like smoke test for the Rust JNI library. Exercises the real native session/PTY path on the host shell; it
 * does not require a guest rootfs.
 */
@RunWith(AndroidJUnit4::class)
class PiuTermNativeSmokeTest {
    @Test
    fun jniSessionRoundTrip() {
        assertTrue(PiuTermNative.initialize())
        val handle = PiuTermNative.createSession("/system/bin/sh", 80, 24)
        assertTrue("createSession returned $handle", handle > 0)
        try {
            assertTrue(PiuTermNative.writeInput(handle, "printf piuterm-jni\n".toByteArray()))

            var output = ""
            var snapshot = ""
            var seen = false
            for (attempt in 0 until 50) {
                output += PiuTermNative.readOutput(handle).toString(Charsets.UTF_8)
                snapshot = PiuTermNative.sessionSnapshot(handle).orEmpty()
                if (output.contains(MARKER) || snapshot.contains(MARKER)) {
                    seen = true
                    break
                }
                Thread.sleep(100)
            }
            assertTrue("marker missing: output=$output snapshot=$snapshot", seen)

            assertTrue(PiuTermNative.resizeTerminal(handle, 100, 30))
            assertTrue(
                "unexpected session state: ${PiuTermNative.getSessionState(handle)}",
                PiuTermNative.getSessionState(handle) in setOf("running", "exited"),
            )
        } finally {
            PiuTermNative.closeSession(handle)
            PiuTermNative.shutdown()
        }
    }

    @Test
    fun verifyRootfsRejectsCorruptArchive() {
        assertTrue(PiuTermNative.initialize())
        val file = File(cacheDir(), "rootfs-smoke.bin")
        val original = "integrity-check-payload".toByteArray()
        val digest =
            MessageDigest.getInstance("SHA-256").digest(original).joinToString("") {
                "%02x".format(it.toInt() and 0xff)
            }
        file.writeBytes(original)
        try {
            assertTrue(PiuTermNative.verifyRootfs(file.absolutePath, digest))
            file.writeBytes("corrupted-payload".toByteArray())
            assertFalse(PiuTermNative.verifyRootfs(file.absolutePath, digest))
        } finally {
            file.delete()
            PiuTermNative.shutdown()
        }
    }

    @Test
    fun sessionPersistenceRoundTrip() {
        assertTrue(PiuTermNative.initialize())
        val handle = PiuTermNative.createSession("/system/bin/sh", 80, 24)
        assertTrue("createSession returned $handle", handle > 0)
        try {
            assertTrue(PiuTermNative.writeInput(handle, "printf piuterm-persist\n".toByteArray()))
            val exported = PiuTermNative.exportSessions()
            assertTrue(
                "exported sessions miss the shell: $exported",
                exported.contains("/system/bin/sh"),
            )
            assertTrue(
                "importSessions returned no sessions",
                PiuTermNative.importSessions(exported) >= 1,
            )

            var aliasSnapshot = ""
            for (attempt in 0 until 50) {
                PiuTermNative.readOutput(handle)
                aliasSnapshot = PiuTermNative.getTerminalSnapshot(handle).orEmpty()
                if (aliasSnapshot.contains("piuterm-persist")) break
                Thread.sleep(100)
            }
            assertTrue(
                "alias snapshot missed the text: $aliasSnapshot",
                aliasSnapshot.contains("piuterm-persist"),
            )
            assertNull("bad handle has a state", PiuTermNative.getSessionState(Long.MAX_VALUE))
        } finally {
            closeAllLiveSessions()
            PiuTermNative.shutdown()
        }
    }

    @Test
    fun backupRoundTripAndWrongPassphrase() {
        assertTrue(PiuTermNative.initialize())
        val sourceDir = File(cacheDir(), "piuterm-backup-source")
        val restoredDir = File(cacheDir(), "piuterm-backup-restored")
        val wrongPassDir = File(cacheDir(), "piuterm-backup-wrong-pass")
        val archive = File(cacheDir(), "piuterm-backup.bak")
        val payload = "piuterm-backup-payload".toByteArray()
        try {
            sourceDir.mkdirs()
            File(sourceDir, "note.txt").writeBytes(payload)
            assertTrue(
                "createBackup failed",
                PiuTermNative.createBackup(
                    sourceDir.absolutePath,
                    archive.absolutePath,
                    "right-passphrase",
                ),
            )
            assertTrue(
                "restoreBackup failed",
                PiuTermNative.restoreBackup(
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
                    !PiuTermNative.restoreBackup(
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
            PiuTermNative.shutdown()
        }
    }

    @Test
    fun installRootfsFromSyntheticPackage() {
        assertTrue(PiuTermNative.initialize())
        val archive = File(cacheDir(), "piuterm-rootfs-smoke.zip")
        val destination = File(cacheDir(), "piuterm-rootfs-smoke-installed")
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
                PiuTermNative.isRootfsInstalled(manifest, destination.absolutePath),
            )
            assertTrue(
                "installRootfs failed",
                PiuTermNative.installRootfs(
                    archive.absolutePath,
                    manifest,
                    destination.absolutePath,
                ),
            )
            assertTrue(
                "installed tree is incomplete",
                PiuTermNative.isRootfsInstalled(manifest, destination.absolutePath),
            )
            assertArrayEquals(payload, File(destination, entryName).readBytes())
        } finally {
            destination.deleteRecursively()
            archive.delete()
            PiuTermNative.shutdown()
        }
    }

    @Test
    fun terminalGridSnapshotRoundTrip() {
        assertTrue(PiuTermNative.initialize())
        val handle = PiuTermNative.createTerminal(80, 24)
        assertTrue("createTerminal returned $handle", handle > 0)
        val marker = "piuterm-grid"
        try {
            assertTrue(PiuTermNative.appendTerminal(handle, marker.toByteArray()))
            val snapshot = PiuTermNative.terminalSnapshot(handle).orEmpty()
            assertTrue("marker missing from snapshot: $snapshot", snapshot.contains(marker))
            assertTrue("screen missing from snapshot: $snapshot", snapshot.contains("\"screen\""))
        } finally {
            assertTrue("closeTerminal failed", PiuTermNative.closeTerminal(handle))
            PiuTermNative.shutdown()
        }
    }

    private fun closeAllLiveSessions() {
        for (value in 1..SESSION_HANDLE_PROBE_LIMIT) {
            val handle = value.toLong()
            if (PiuTermNative.getSessionState(handle) != null) {
                PiuTermNative.closeSession(handle)
            }
        }
    }
}
