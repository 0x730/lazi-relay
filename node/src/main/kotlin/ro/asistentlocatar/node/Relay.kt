package ro.asistentlocatar.node

import ro.asistentlocatar.signing.HouseholdKey
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

private const val STORE = "LAZI_RELAY_STORE"
private const val KEY = "LAZI_RELAY_KEY"
private const val PORT = "LAZI_RELAY_PORT"
private const val BIND = "LAZI_RELAY_BIND"
private const val OPERATOR = "LAZI_RELAY_OPERATOR_TOKEN"
private const val REQUIRE_REGISTRATION = "LAZI_RELAY_REQUIRE_REGISTRATION"
private const val SWEEP_SECONDS = "LAZI_RELAY_SWEEP_SECONDS"
private const val DEVICE_ORIGIN = "LAZI_RELAY_DEVICE_ORIGIN"
private const val ROUTE_MAX_ENTRIES = "LAZI_RELAY_ROUTE_MAX_ENTRIES"
private const val ROUTE_MAX_BYTES = "LAZI_RELAY_ROUTE_MAX_BYTES"
private const val DEFAULT_SWEEP_SECONDS = 900L

private const val USAGE = "usage: relay [init-key]"

/** Owner-only, as a file creation attribute rather than a later chmod. */
private val OWNER_ONLY_FILE = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))
private val OWNER_ONLY_DIRECTORY = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"))

public fun main(args: Array<String>): Unit {
    setIfAbsent("sun.net.httpserver.maxReqTime", "30")
    setIfAbsent("sun.net.httpserver.maxRspTime", "30")

    val keyFile = File(required(KEY))
    when {
        args.isEmpty() -> Unit
        args.size == 1 && args[0] == "init-key" -> return initKey(keyFile)
        else -> exit(USAGE)
    }

    val store = File(required(STORE))
    requirePrivateDirectory(store, STORE)
    requirePrivateDirectory(keyFile, KEY)

    if (!keyFile.exists()) {
        exit(
            "$KEY does not exist: ${keyFile.absolutePath}\n" +
                "Refusing to start rather than mint a new service identity, which would " +
                "read to every pinned client as a key change.\n" +
                "If this really is the first start, run once with: init-key",
        )
    }
    val key = HouseholdKey.fromEncryptedBackupSeedOrNull(keyFile.readText().trim())
        ?: exit("$KEY is not a usable Ed25519 seed: ${keyFile.absolutePath}")

    val port = port()
    val bindHost = bindHost()
    val requireRegistration = requireRegistrationFlag()
    val sweepSeconds = sweepIntervalSeconds()
    val deviceOrigin = deviceOrigin(bindHost)
    val routeCapacity = try {
        routeCapacity { System.getenv(it) }
    } catch (refusal: IllegalArgumentException) {
        exit(refusal.message ?: "The route figures could not be read")
    }
    val operatorToken = System.getenv(OPERATOR)?.takeIf { it.isNotBlank() }
    if (operatorToken != null && operatorToken.length < 32) {
        exit("$OPERATOR is too short to be a credential: use at least 32 characters")
    }

    val signer = CustodySigner(key)
    val mailbox = try {
        SqliteMailbox.open(
            store, { System.currentTimeMillis() / 1000 }, signer,
            maxEntriesPerRoute = routeCapacity.entries, maxBytesPerRoute = routeCapacity.bytes,
        )
    } catch (refusal: IllegalStateException) {
        val detail = refusal.message ?: "The store could not be opened"
        val newer = detail.startsWith("Store schema is version")
        exit(
            if (newer) {
                "$detail\n" +
                    "The store at ${store.absolutePath} was written by a newer build.\n" +
                    "Restore the store alongside the binary, or deploy the newer build again."
            } else {
                detail
            },
        )
    } catch (refusal: IllegalArgumentException) {
        // A figure the store refuses. The settings are bounded to what it takes; should one get through
        // anyway, the operator reads the store's own words rather than a stack trace.
        exit(refusal.message ?: "The store refused its figures")
    }

    val sweeper = Executors.newSingleThreadScheduledExecutor { runnable ->
        Thread(runnable, "lazi-relay-sweep").apply { isDaemon = true }
    }
    sweeper.scheduleWithFixedDelay(
        { runCatching { mailbox.sweepExpired() } },
        sweepSeconds,
        sweepSeconds,
        TimeUnit.SECONDS,
    )

    val service = MailboxService(
        mailbox = mailbox,
        port = port,
        limiter = RateLimiter({ System.currentTimeMillis() / 1000 }),
        registry = CommunityRegistry(mailbox, { System.currentTimeMillis() / 1000 }),
        operatorToken = operatorToken,
        requireRegistration = requireRegistration,
        bindHost = bindHost,
        deviceOrigin = deviceOrigin,
    )
    Runtime.getRuntime().addShutdownHook(
        Thread {
            sweeper.shutdownNow()
            service.stop()
            mailbox.close()
            println("relay stopped")
        },
    )
    service.start()
    println("relay listening on $bindHost:${service.boundPort}")
    println("store ${store.absolutePath}")
    println("service did ${signer.serviceDid}")
    println(if (operatorToken != null) "registration enabled" else "registration not enabled")
    println(if (requireRegistration) "registration gate required" else "registration gate open")
    println("expiry sweep every ${sweepSeconds}s")
    println(if (deviceOrigin != null) "protected device profile at $deviceOrigin" else "protected device profile closed")
    println("a route holds up to ${routeCapacity.entries} entries and ${routeCapacity.bytes} bytes")
}

private fun initKey(keyFile: File) {
    val path = keyFile.absoluteFile.toPath()
    val key = try {
        createServiceIdentity(path)
    } catch (_: FileAlreadyExistsException) {
        exit("$KEY already exists: $path\nRefusing to overwrite a service identity.")
    }
    println("wrote $path")
    println("service did ${key.did}")
}

internal fun createServiceIdentity(path: java.nio.file.Path): HouseholdKey {
    Files.createDirectories(path.parent, OWNER_ONLY_DIRECTORY)
    val key = HouseholdKey.generate()
    Files.newByteChannel(
        path,
        setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
        OWNER_ONLY_FILE,
    ).use { it.write(ByteBuffer.wrap(key.exportSeedForEncryptedBackup().encodeToByteArray())) }
    return key
}

private fun requirePrivateDirectory(file: File, name: String) {
    val directory = file.absoluteFile.parentFile?.toPath() ?: exit("$name has no directory: ${file.absolutePath}")
    val shared = sharedPermissionsOf(directory)
    if (shared.isNotEmpty()) {
        exit(
            "$name's directory is reachable beyond its owner: $directory ($shared)\n" +
                "SQLite recreates -wal and -shm on every start under the umask, so the file mode " +
                "cannot hold this and the directory has to: chmod 700 it.",
        )
    }
}

internal fun sharedPermissionsOf(directory: java.nio.file.Path): List<PosixFilePermission> {
    if (!Files.exists(directory)) {
        Files.createDirectories(directory, OWNER_ONLY_DIRECTORY)
        return emptyList()
    }
    return Files.getPosixFilePermissions(directory).filterNot { it in OWNER_PERMISSIONS }
}

private val OWNER_PERMISSIONS = setOf(
    PosixFilePermission.OWNER_READ,
    PosixFilePermission.OWNER_WRITE,
    PosixFilePermission.OWNER_EXECUTE,
)

private fun port(): Int {
    val configured = System.getenv(PORT) ?: return 8730
    return configured.toIntOrNull()?.takeIf { it in 1..65_535 }
        ?: exit("$PORT is not a port number: $configured")
}

private fun bindHost(): String {
    val raw = System.getenv(BIND)?.trim()?.takeIf { it.isNotEmpty() } ?: return "127.0.0.1"
    return when (raw) {
        "127.0.0.1", "0.0.0.0", "::1", "::" -> raw
        else -> exit("$BIND must be 127.0.0.1, 0.0.0.0, ::1, or :: (got: $raw)")
    }
}

/**
 * The external HTTPS origin residents pin for `/r/1/` (`relay-device-write-v1`). Unset keeps the
 * protected profile closed. TLS terminates in front of the relay, so it must listen on loopback.
 */
private fun deviceOrigin(bindHost: String): String? {
    val raw = System.getenv(DEVICE_ORIGIN)?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    if (!DeviceWrite.validOrigin(raw)) {
        exit("$DEVICE_ORIGIN must be an https origin with a lowercase host, no path and no default port (got: $raw)")
    }
    if (bindHost != "127.0.0.1") exit("$DEVICE_ORIGIN requires $BIND=127.0.0.1 behind the TLS terminator")
    return raw
}

/** A protected route's figures (relay-hardening-contract, trial step for 0.13). */
internal data class RouteCapacity(val entries: Int, val bytes: Long)

/**
 * The two route figures. Unset, each is the store's route default. A value may lower a figure,
 * never raise it above the store's own ceiling, and a route always holds at least one maximum
 * entry; anything else is refused with the message thrown.
 */
internal fun routeCapacity(environment: (String) -> String?): RouteCapacity = RouteCapacity(
    entries = bounded(
        environment(ROUTE_MAX_ENTRIES), ROUTE_MAX_ENTRIES, "entries",
        SqliteMailbox.MAX_ENTRIES_PER_ROUTE.toLong(), 1, "", SqliteMailbox.MAX_ENTRIES_TOTAL.toLong(),
    ).toInt(),
    bytes = bounded(
        environment(ROUTE_MAX_BYTES), ROUTE_MAX_BYTES, "bytes",
        SqliteMailbox.MAX_BYTES_PER_ROUTE, SqliteMailbox.MAX_ENTRY_BYTES.toLong(), ", one maximum entry,", SqliteMailbox.MAX_BYTES_TOTAL,
    ),
)

private fun bounded(raw: String?, name: String, unit: String, default: Long, floor: Long, why: String, ceiling: Long): Long {
    if (raw == null) return default
    val digits = raw.trim().takeIf { it.isNotEmpty() && it.all { char -> char in '0'..'9' } }
    return digits?.toLongOrNull()?.takeIf { it in floor..ceiling }
        ?: throw IllegalArgumentException("$name must be a whole number of $unit from $floor$why to $ceiling, the store's ceiling (got: $raw)")
}

private fun requireRegistrationFlag(): Boolean {
    val raw = System.getenv(REQUIRE_REGISTRATION)?.trim()?.lowercase() ?: return false
    return when (raw) {
        "true", "1", "yes" -> true
        "false", "0", "no", "" -> false
        else -> exit("$REQUIRE_REGISTRATION must be true or false, got: $raw")
    }
}

private fun sweepIntervalSeconds(): Long {
    val raw = System.getenv(SWEEP_SECONDS)?.trim() ?: return DEFAULT_SWEEP_SECONDS
    return raw.toLongOrNull()?.takeIf { it in 1L..86_400L }
        ?: exit("$SWEEP_SECONDS must be between 1 and 86400 seconds, got: $raw")
}

private fun setIfAbsent(property: String, value: String) {
    if (System.getProperty(property) == null) System.setProperty(property, value)
}

private fun required(name: String): String =
    System.getenv(name) ?: exit("$name is not set. The relay takes no defaults for where it stores or signs.")

private fun exit(message: String): Nothing {
    System.err.println(message)
    kotlin.system.exitProcess(1)
}
