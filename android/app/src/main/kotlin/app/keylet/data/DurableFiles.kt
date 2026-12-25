package app.keylet.data

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** File operations that survive a crash (ADR 0004 section 9); an interface so tests can make them fail. */
interface DurableFiles {
    /** Temporary file, sync, rename, directory sync, read back and compare. */
    fun write(file: File, bytes: ByteArray)

    /** Deletes [file] (a missing one is fine) and syncs its directory. */
    fun delete(file: File)

    /**
     * The names in [directory]; empty when the directory is confirmed not to exist, null when it can't be told
     * (an I/O error is never "empty").
     */
    fun list(directory: File): List<String>?

    /** True only when the directory was listed and [file] isn't in it. */
    fun isAbsent(file: File): Boolean {
        val names = list(file.absoluteFile.parentFile ?: return false) ?: return false
        return file.name !in names
    }
}

object FileDurableFiles : DurableFiles {
    override fun write(file: File, bytes: ByteArray) {
        val dir = file.absoluteFile.parentFile ?: throw IOException("no directory")
        if (!dir.isDirectory) {
            if (!dir.mkdirs() && !dir.isDirectory) throw IOException("cannot create directory")
            dir.parentFile?.let(::sync)
        }
        val tmp = File(dir, "${file.name}.tmp")
        try {
            FileOutputStream(tmp).use {
                it.write(bytes)
                it.fd.sync()
            }
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
        } finally {
            tmp.delete()  // gone already after a successful rename
        }
        sync(dir)
        if (!file.readBytes().contentEquals(bytes)) throw IOException("file did not read back")
    }

    override fun delete(file: File) {
        val dir = file.absoluteFile.parentFile ?: throw IOException("no directory")
        if (!file.delete() && !isAbsent(file)) throw IOException("could not delete a file")
        if (dir.isDirectory) sync(dir)
    }

    override fun list(directory: File): List<String>? {
        directory.list()?.let { return it.asList() }
        val parent = directory.absoluteFile.parentFile ?: return null
        val siblings = list(parent) ?: return null
        return if (directory.name in siblings) null else emptyList()
    }

    private fun sync(directory: File) {
        FileChannel.open(directory.toPath(), StandardOpenOption.READ).use { it.force(true) }
    }
}
