/**
 * The middle.
 *
 * Every record this repository signs needs something to carry it, and until now
 * nothing did: `pendingMailbox` was a signed 32-hex string in every invitation
 * pointing at a postbox that did not exist, and the only working delivery was a
 * person pasting text into WhatsApp.
 *
 * This is the smallest thing that moves a byte between two devices. It is blind
 * by construction — it stores an opaque mailbox id, opaque bytes and two
 * timestamps, and cannot read, attribute or retain anything else — and its
 * expiry is enforced by the store on every request rather than by a job someone
 * can forget to run.
 *
 * JDK-only: `com.sun.net.httpserver`, no new dependency and no network at build
 * time. It binds loopback by default, and TLS terminates in a reverse proxy in
 * front of it.
 */
plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.sqldelight)
    // So the runbook's "build the distribution, start the service" is followable.
    // Without an entry point the limiter and the quotas are only ever constructed
    // by tests, which is indistinguishable from not having them.
    application
}

application {
    mainClass.set("ro.asistentlocatar.node.RelayKt")
}

// The relay's release version, kept in one place: this build stamps it into the jar, and
// scripts/open-relay/export.py reads it for the public lazi-relay release (card 0310).
// The artifact names stay unversioned, so the deploy steps that copy them do not change.
val relayVersion: String = file("VERSION").readText().trim()

tasks.jar {
    manifest {
        attributes("Implementation-Title" to "lazi-relay", "Implementation-Version" to relayVersion)
    }
}

sqldelight {
    databases {
        create("MailboxDatabase") {
            packageName.set("ro.asistentlocatar.node.db")
        }
    }
}

kotlin {
    explicitApi()
    compilerOptions {
        allWarningsAsErrors.set(true)
    }
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

dependencies {
    // In the Lazi repository the protocol types come from shared-core and
    // shared-artifacts; this export gathers the ones the relay uses into relay-protocol.
    implementation(project(":relay-protocol"))
    // The relay signs custody assertions with the same envelope every other party
    // in this system uses, so a client verifies it with machinery it already has.
    implementation(project(":shared-signing"))
    // Already pinned and verified for shared-core; the relay needs no new one.
    // Note for whoever adds a logging dependency here: sqlite-jdbc logs through
    // SLF4J and finds no binding, so it stays silent. Adding one would start
    // writing this service's statements to a file, which is the opposite of the
    // property the store is built for. If logging is ever wanted, bind it
    // deliberately and exclude the driver.
    implementation(libs.sqldelight.sqlite.driver)
    testImplementation(libs.kotlin.test)
    // The end-to-end exchange test needs the real records and a real HPKE provider:
    // carrying a synthetic payload would prove the middle and nothing else.
    testImplementation(platform(libs.bouncycastle.bom))
    testImplementation(libs.bouncycastle.prov)
    testImplementation(libs.kotlinx.datetime)
}
