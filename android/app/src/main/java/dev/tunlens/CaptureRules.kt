package dev.tunlens

import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket

/**
 * iptables rules for root-mode capture. One TCP REDIRECT rule per selected UID;
 * an optional UDP:53 REDIRECT rule when DNS capture is enabled.
 */
object CaptureRules {
    const val DEFAULT_TCP_PORT = 1081
    const val DEFAULT_DNS_PORT = 1053
    private const val LOOPBACK = "127.0.0.1"

    private fun uidRule(
        uid: Int,
        protocol: String,
        extra: String,
        port: Int,
        add: Boolean,
    ): RootShell.Result {
        val op = if (add) "-A" else "-D"
        return RootShell.run(
            "iptables -t nat $op OUTPUT -m owner --uid-owner $uid -p $protocol $extra " +
                "-j REDIRECT --to-ports $port"
        )
    }

    fun addTcp(uid: Int, port: Int = DEFAULT_TCP_PORT): RootShell.Result =
        uidRule(uid, "tcp", "! -d $LOOPBACK", port, add = true)

    fun removeTcp(uid: Int, port: Int = DEFAULT_TCP_PORT): RootShell.Result =
        uidRule(uid, "tcp", "! -d $LOOPBACK", port, add = false)

    fun addDns(uid: Int, port: Int = DEFAULT_DNS_PORT): RootShell.Result =
        uidRule(uid, "udp", "--dport 53", port, add = true)

    fun removeDns(uid: Int, port: Int = DEFAULT_DNS_PORT): RootShell.Result =
        uidRule(uid, "udp", "--dport 53", port, add = false)

    /**
     * Delete any REDIRECT rules for our listener ports left by a previous crash.
     * `iptables -S` prints each rule in a form that can be replayed with `-D`.
     */
    fun flushStale(ports: List<Int> = listOf(DEFAULT_TCP_PORT, DEFAULT_DNS_PORT)): List<String> {
        val errors = mutableListOf<String>()
        val listing = RootShell.run("iptables -t nat -S OUTPUT")
        if (!listing.ok) {
            errors += "cannot list iptables nat OUTPUT: ${listing.summary()}"
            return errors
        }
        val patterns = ports.map { port ->
            Regex("""-j\s+REDIRECT\b.*--to-ports\s+$port(\s|$)""")
        }
        for (line in listing.stdout.lineSequence()) {
            val rule = line.trim()
            if (!rule.startsWith("-A ")) continue
            if (patterns.none { it.containsMatchIn(rule) }) continue
            val delete = "iptables -t nat " + rule.replaceFirst("-A ", "-D ")
            val result = RootShell.run(delete)
            if (!result.ok) {
                errors += "cannot delete stale rule '$rule': ${result.summary()}"
            }
        }
        return errors
    }

    /** Pre-flight check before asking the native TCP listener to bind. */
    fun portFree(port: Int): Boolean = runCatching {
        ServerSocket().use { socket ->
            socket.reuseAddress = false
            socket.bind(InetSocketAddress(InetAddress.getByName(LOOPBACK), port))
        }
        true
    }.getOrDefault(false)

    /** Pre-flight check before asking the native UDP DNS listener to bind. */
    fun udpPortFree(port: Int): Boolean = runCatching {
        DatagramSocket(null).use { socket ->
            socket.reuseAddress = false
            socket.bind(InetSocketAddress(InetAddress.getByName(LOOPBACK), port))
        }
        true
    }.getOrDefault(false)
}
