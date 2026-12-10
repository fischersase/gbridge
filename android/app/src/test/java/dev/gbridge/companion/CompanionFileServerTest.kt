package dev.gbridge.companion

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.nio.file.Files

class CompanionFileServerTest {
    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun rejectsOver110TraversalSymlinkNullByteAndPrivatePathPayloads() {
        val outer = tempFolder.newFolder("outer")
        val root = File(outer, "emulated_0").apply { mkdirs() }
        val secret = File(outer, "secret.txt").apply { writeText("TOP_SECRET") }
        File(root, "DCIM/Camera").mkdirs()
        File(root, "Android/data/com.bank").mkdirs()
        File(root, "Android/obb/com.game").mkdirs()
        File(root, "data/data/com.bank").mkdirs()
        File(root, "Android/data/com.bank/token.txt").writeText("TOKEN")
        File(root, "DCIM/Camera/safe.jpg").writeText("JPEG")

        val sandbox = PathSandbox(root)
        assertTrue(sandbox.resolveExisting("DCIM/Camera/safe.jpg").isSuccess)

        val payloads =
            mutableListOf(
                "..",
                "../secret.txt",
                "../../etc/passwd",
                "DCIM/../../secret.txt",
                "DCIM/Camera/../../../secret.txt",
                "..\\secret.txt",
                "DCIM\\..\\..\\secret.txt",
                "/../secret.txt",
                "Android/data",
                "Android/data/com.bank/token.txt",
                "ANDROID/DATA/com.bank/token.txt",
                "android/obb/com.game",
                "data/data/com.bank",
                "DATA/data/com.bank",
                "\\\\server\\share\\evil.txt",
                "//server/share/evil.txt",
                "C:/Windows/System32/cmd.exe",
                "D:secret.txt",
                "DCIM/photo.jpg:ads",
                "DCIM/photo\u0000.jpg",
                "\u0000",
                "DCIM/bad\nname.jpg",
                "DCIM/bad\rname.jpg",
                "DCIM/bad\tname.jpg",
                "DCIM/bad\u007fname.jpg",
            )
        for (depth in 1..25) {
            payloads.add("${"../".repeat(depth)}secret.txt")
            payloads.add("DCIM/${"..\\".repeat(depth)}secret.txt")
        }
        for (ctrl in 0 until 0x20) {
            payloads.add("DCIM/ctrl${ctrl.toChar()}file.jpg")
        }
        for (sub in listOf("data", "DATA", "Data", "obb", "OBB", "Obb")) {
            payloads.add("Android/$sub/pkg/file.db")
            payloads.add("./Android/$sub/pkg/file.db")
            payloads.add("Android\\$sub\\pkg\\file.db")
        }

        assertTrue("Expected >= 110 traversal payloads", payloads.size >= 110)
        for (payload in payloads) {
            assertTrue("resolveExisting must reject: $payload", sandbox.resolveExisting(payload).isFailure)
            assertTrue("resolveTarget must reject: $payload", sandbox.resolveTarget(payload).isFailure)
        }

        // Verify symlink escapes outside sandbox root are rejected (`NFR-SEC-004`).
        val escapeLink = File(root, "DCIM/escape_link.jpg").toPath()
        Files.createSymbolicLink(escapeLink, secret.toPath())
        val escapeDir = File(root, "DCIM/escape_dir").toPath()
        Files.createSymbolicLink(escapeDir, outer.toPath())

        assertTrue(sandbox.resolveExisting("DCIM/escape_link.jpg").isFailure)
        assertTrue(sandbox.resolveTarget("DCIM/escape_link.jpg").isFailure)
        assertTrue(sandbox.resolveExisting("DCIM/escape_dir/secret.txt").isFailure)
        assertTrue(sandbox.resolveTarget("DCIM/escape_dir/outside_new.txt").isFailure)
    }

    @Test
    fun supportsFullReadWriteMediaStoreNotifyRecentMediaAndReadOnlyGuard() {
        val root = tempFolder.newFolder("phone_storage")
        File(root, "DCIM/Camera").mkdirs()
        File(root, "Pictures/Screenshots").mkdirs()
        File(root, "Documents").mkdirs()
        File(root, "DCIM/Camera/IMG_001.jpg").writeBytes(byteArrayOf(0xFF.toByte(), 0xD8.toByte(), 0x01, 0x02))
        File(root, "Pictures/Screenshots/shot.png").writeBytes(byteArrayOf(0x89.toByte(), 0x50, 0x4E, 0x47))

        val scannedPaths = mutableListOf<String>()
        val server = CompanionFileServer(root, "Pixel 10 Pro") { file -> scannedPaths.add(file.name) }

        // 1. StatFs & Recent Media & Thumbnail
        val fsInfo = (server.statFs() as VfsOpResult.Ok).value
        assertEquals("Pixel 10 Pro", fsInfo.volumeLabel)
        assertTrue(fsInfo.totalBytes > 0L)

        val recent = (server.listRecentMedia(10) as VfsOpResult.Ok).value
        assertEquals(2, recent.size)

        val thumb = (server.getThumbnail("DCIM/Camera/IMG_001.jpg") as VfsOpResult.Ok).value
        assertEquals("image/jpeg", thumb.mimeType)
        assertEquals(4, thumb.data.size)

        // 2. Create, WriteRange, ReadRange, Truncate, Rename, Mkdir, Rmdir, Unlink
        assertTrue(server.mkdir("Documents/Project") is VfsOpResult.Ok)
        assertTrue(server.createFile("Documents/Project/notes.txt", exclusive = true) is VfsOpResult.Ok)

        val writeRes =
            (
                server.writeRange(
                    "Documents/Project/notes.txt",
                    0L,
                    "Hello Windows!".encodeToByteArray(),
                    truncateAfter = true,
                ) as VfsOpResult.Ok
            ).value
        assertEquals(14, writeRes.bytesWritten)
        assertEquals(14L, writeRes.newSize)
        assertTrue(scannedPaths.contains("notes.txt"))

        val readRes = (server.readRange("Documents/Project/notes.txt", 6L, 8) as VfsOpResult.Ok).value
        assertArrayEquals("Windows!".encodeToByteArray(), readRes.data)
        assertTrue(readRes.eof)

        assertTrue(server.truncate("Documents/Project/notes.txt", 5L) is VfsOpResult.Ok)
        assertEquals(5L, (server.stat("Documents/Project/notes.txt") as VfsOpResult.Ok).value.size)

        assertTrue(
            server.rename("Documents/Project/notes.txt", "Documents/Project/final.txt") is VfsOpResult.Ok,
        )
        assertEquals(VfsErrorCode.NOT_FOUND, (server.stat("Documents/Project/notes.txt") as VfsOpResult.Err).code)

        // 3. Read-Only mode blocks writes/deletes while keeping reads operational
        server.setReadOnly(true)
        assertEquals(VfsErrorCode.READ_ONLY, (server.unlink("Documents/Project/final.txt") as VfsOpResult.Err).code)
        assertTrue(server.readRange("Documents/Project/final.txt", 0L, 5) is VfsOpResult.Ok)

        // 4. Disable kill-switch blocks all operations
        server.setEnabled(false)
        assertEquals(VfsErrorCode.DISABLED, (server.stat("Documents/Project/final.txt") as VfsOpResult.Err).code)

        // 5. Re-enable writable mode and clean up
        server.setEnabled(true)
        server.setReadOnly(false)
        assertTrue(server.unlink("Documents/Project/final.txt") is VfsOpResult.Ok)
        assertTrue(server.rmdir("Documents/Project") is VfsOpResult.Ok)
    }
}
