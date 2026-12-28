package dev.tunlens

import java.util.concurrent.TimeUnit

/**
 * Runs commands through `su -c`. stdout and stderr are drained on separate
 * threads so a chatty or hung root command cannot block the caller forever.
 */
object RootShell {
    data class Result(val exitCode: Int, val stdout: String, val stderr: String) {
        val ok: Boolean get() = exitCode == 0
        fun summary(): String = (stdout + stderr).trim()
    }

    fun run(command: String, timeoutSeconds: Long = 20): Result {
        val process = try {
            ProcessBuilder("su", "-c", command).start()
        } catch (err: Exception) {
            return Result(-1, "", "cannot run su: ${err.message}")
        }

        var stdout = ""
        var stderr = ""
        val outReader = Thread {
            stdout = runCatching {
                process.inputStream.bufferedReader().use { it.readText() }
            }.getOrDefault("")
        }.apply {
            isDaemon = true
            start()
        }
        val errReader = Thread {
            stderr = runCatching {
                process.errorStream.bufferedReader().use { it.readText() }
            }.getOrDefault("")
        }.apply {
            isDaemon = true
            start()
        }

        val finished = runCatching {
            process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        }.getOrDefault(false)
        if (!finished) {
            runCatching { process.destroyForcibly() }
            runCatching { process.waitFor(1, TimeUnit.SECONDS) }
        }
        runCatching { outReader.join(500) }
        runCatching { errReader.join(500) }
        val code = if (finished) runCatching { process.exitValue() }.getOrDefault(-1) else -1
        val error = if (finished) stderr else stderr.ifEmpty { "command timed out after ${timeoutSeconds}s" }
        return Result(code, stdout, error)
    }

    fun isRoot(): Boolean = run("id -u").stdout.trim() == "0"

    fun hasIptables(): Boolean =
        run("command -v iptables || which iptables").stdout.isNotBlank()
}
