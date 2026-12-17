import org.jetbrains.kotlin.gradle.dsl.JvmTarget

/**
 * The signing envelope: `did:key`, Ed25519, JCS canonical bytes, detached JWS.
 *
 * Its own module rather than part of `shared-core`, so that `shared-core`'s
 * `commonMain` keeps its no-crypto-dependency property and the seam between the
 * format — which is free forever — and anything commercial stays explicit.
 * A KMP module with a single `jvm()` target, mirroring `shared-core`, because
 * the node has to verify what the phone signs.
 */
plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

kotlin {
    explicitApi()

    compilerOptions {
        allWarningsAsErrors.set(true)
    }

    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_21)
        }
    }

    sourceSets {
        commonTest.dependencies {
            implementation(libs.kotlin.test)
        }
        jvmMain.dependencies {
            implementation(project.dependencies.platform(libs.bouncycastle.bom))
            implementation(libs.bouncycastle.prov)
        }
        jvmTest.dependencies {
            implementation(libs.kotlinx.serialization.json)
        }
    }
}

tasks.withType<Test>().configureEach {
    // The vectors live outside this module's source set. Undeclared, Gradle sees
    // no changed input, reports UP-TO-DATE, and the conformance tests silently
    // stop running — the same trap `shared-core` documents for the contract
    // guard. A guard that does not run is worse than no guard, because it is
    // believed.
    inputs.dir(rootProject.file("contracts/signing-envelope-v1"))
        .withPathSensitivity(PathSensitivity.RELATIVE)
        .withPropertyName("signingEnvelopeVectors")
    // Same trap, same fix: the frozen hostile-input corpus for card 0083 lives
    // in the spec workspace beside the upstream vectors it derives from.
    inputs.dir(rootProject.file("contracts/release-assurance-v1"))
        .withPathSensitivity(PathSensitivity.RELATIVE)
        .withPropertyName("releaseAssuranceCorpus")
    // RelayDeviceWriteVectorTest: the independently signed relay-device-write-v1 request (0156).
    inputs.dir(rootProject.file("contracts/relay-device-write-v1"))
        .withPathSensitivity(PathSensitivity.RELATIVE)
        .withPropertyName("relayDeviceWriteVector")
}
