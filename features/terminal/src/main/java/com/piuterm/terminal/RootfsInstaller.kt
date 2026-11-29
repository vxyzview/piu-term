package com.piuterm.terminal

import android.content.Context
import android.os.Trace
import android.system.Os
import com.piuterm.file.child
import com.piuterm.utils.getTempDir
import com.termux.terminal.NativeBridge
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

internal data class RootfsEntry(
    val path: String,
    val type: String,
    val mode: Int,
    val size: Long,
    val target: String?,
)

internal data class RootfsManifest(val bytes: Long, val entries: List<RootfsEntry>)

/** Hand-rolled TSV parse: no reflection, so R8 cannot break first launch. */
internal fun parseRootfsManifest(text: String): RootfsManifest {
    var bytes = 0L
    val entries = mutableListOf<RootfsEntry>()
    text.lineSequence().forEach { line ->
        val parts = line.split('\t')
        when (parts.firstOrNull()) {
            "B" -> bytes = parts.getOrNull(1)?.toLongOrNull() ?: 0L
            "D",
            "L",
            "F" -> {
                val path = parts.getOrNull(1) ?: return@forEach
                val type = parts[0].lowercase()
                val mode = parts.getOrNull(2)?.toIntOrNull() ?: 0
                val size = if (type == "f") parts.getOrNull(3)?.toLongOrNull() ?: 0L else 0L
                val target = if (type == "l") parts.getOrNull(3) else null
                entries += RootfsEntry(path, type, mode, size, target)
            }
        }
    }
    return RootfsManifest(bytes, entries)
}

/** Rejects absolute paths and any `..` segment before they touch the filesystem. */
internal fun isSafeEntryPath(path: String): Boolean = !path.startsWith("/") && path.split('/').none { it == ".." }

/**
 * A link target is safe only if it stays inside the rootfs. Relative targets resolve from the link's own directory;
 * absolute targets are guest paths and resolve from the root (proot re-roots them on the guest side).
 */
internal fun isSafeLinkTarget(linkPath: String, target: String): Boolean {
    val base = if (target.startsWith("/")) "" else File(linkPath).parent.orEmpty()
    val segments = mutableListOf<String>()
    (base + "/" + target.trimStart('/')).split('/').forEach { part ->
        when {
            part.isEmpty() || part == "." -> Unit
            part == ".." -> {
                if (segments.isEmpty()) return false
                segments.removeAt(segments.lastIndex)
            }
            else -> segments += part
        }
    }
    return true
}

/**
 * Installs a rootfs that was already packaged at build time. Files and directories are placed by the Rust engine; this
 * object only reads assets, keeps the marker/config files and reports progress.
 */
object RootfsInstaller {
    fun isAvailable(context: Context, asset: ArchmAsset): Boolean {
        val files = context.assets.list("terminal")?.toSet().orEmpty()
        return "rootfs-${asset.abi}.zip" in files && "rootfs-${asset.abi}.tsv" in files
    }

    suspend fun install(
        context: Context,
        asset: ArchmAsset,
        root: File,
        onProgress: suspend (copied: Long, total: Long) -> Unit,
    ) =
        withContext(Dispatchers.IO) {
            // Named trace section so macrobenchmark can measure the real first-launch cost.
            Trace.beginSection("rootfs_install")
            try {
                installInternal(context, asset, root, onProgress)
            } finally {
                Trace.endSection()
            }
        }

    private suspend fun installInternal(
        context: Context,
        asset: ArchmAsset,
        root: File,
        onProgress: suspend (copied: Long, total: Long) -> Unit,
    ) {
        val manifestName = "terminal/rootfs-${asset.abi}.tsv"
        val zipName = "terminal/rootfs-${asset.abi}.zip"
        val manifestText = context.assets.open(manifestName).use { it.reader().readText() }
        val manifest = parseRootfsManifest(manifestText)

        // A lost marker must not destroy a working userspace: recreate it
        // instead. Only a clearly incomplete tree is replaced.
        val marker = File(root.parentFile, ".terminal_setup_ok_DO_NOT_REMOVE")
        if (isInstallComplete(root, manifest)) {
            marker.createNewFile()
            writeContainerConfig(root)
            onProgress(manifest.bytes, manifest.bytes)
            return
        }
        if (root.exists()) root.deleteRecursively()
        root.mkdirs()
        onProgress(0, manifest.bytes)

        // Native install takes a filesystem path; assets have no path, so stage the zip.
        val zip = File.createTempFile("rootfs-", ".zip", getTempDir())
        try {
            context.assets.open(zipName).use { input -> zip.outputStream().use { input.copyTo(it) } }
            // Rust rejects relative `..` link targets that the old Kotlin installer allowed,
            // so let it place dirs/files and create links here with the original rules.
            val fileManifest = manifestText.lines().filterNot { it.startsWith("L\t") }.joinToString("\n")
            check(NativeBridge.installRootfs(zip.absolutePath, fileManifest, root.absolutePath)) {
                "native rootfs install failed"
            }
            runCatching { Os.chmod(root.absolutePath, 493) }
            // Rust creates directories with the process umask; restore the archived modes.
            manifest.entries
                .filter { it.type == "d" && isSafeEntryPath(it.path) }
                .forEach { entry ->
                    if (entry.mode != 0) runCatching { Os.chmod(File(root, entry.path).absolutePath, entry.mode) }
                }
            manifest.entries
                .filter { it.type == "l" }
                .forEach { entry ->
                    val target = entry.target
                    if (target == null || !isSafeEntryPath(entry.path) || !isSafeLinkTarget(entry.path, target)) {
                        return@forEach
                    }
                    runCatching { Os.symlink(target, File(root, entry.path).absolutePath) }
                }
            check(NativeBridge.isRootfsInstalled(manifestText, root.absolutePath)) {
                "native rootfs verification failed"
            }
        } finally {
            zip.delete()
        }

        onProgress(manifest.bytes, manifest.bytes)
        writeContainerConfig(root)
        marker.createNewFile()
    }

    internal fun isInstallComplete(root: File, manifest: RootfsManifest): Boolean {
        // Only existence matters here. Comparing byte length used to wipe a working
        // rootfs when a user edited a config file and the marker was missing.
        val files = manifest.entries.filter { it.type == "f" && isSafeEntryPath(it.path) }
        // Symlinks are created after the file loop; without this an interruption
        // between the two is mistaken for a finished install.
        val links = manifest.entries.filter { it.type == "l" && isSafeEntryPath(it.path) }
        // Absolute links may resolve outside the sandbox on the host, so check the
        // entry itself rather than following it.
        return files.isNotEmpty() &&
            files.all { File(root, it.path).isFile } &&
            links.all { Files.exists(File(root, it.path).toPath(), LinkOption.NOFOLLOW_LINKS) }
    }

    /** Never write through a symlink planted at a config path: host writes must stay in the rootfs. */
    private fun File.writeGuestConfig(text: String) {
        if (Files.isSymbolicLink(toPath())) runCatching { Files.delete(toPath()) }
        writeText(text)
    }

    private fun writeContainerConfig(root: File) {
        root.child("etc").mkdirs()
        root.child("tmp").mkdirs()
        runCatching { Os.chmod(root.child("tmp").absolutePath, 0b1000000000 or 0b111111111) }
        root.child("etc/hostname").writeGuestConfig("xyz\n")
        val dns = systemDns().ifEmpty { listOf("8.8.8.8", "8.8.4.4") }
        root.child("etc/resolv.conf").writeGuestConfig(dns.joinToString("\n") { "nameserver $it" } + "\n")
        root
            .child("etc/hosts")
            .writeGuestConfig(
                "127.0.0.1   localhost.localdomain localhost xyz\n\n" +
                    "::1         localhost.localdomain localhost ip6-localhost ip6-loopback\n" +
                    "fe00::0     ip6-localnet\nff00::0     ip6-mcastprefix\n" +
                    "ff02::1     ip6-allnodes\nff02::2     ip6-allrouters\nff02::3     ip6-allhosts\n",
            )
    }
}
