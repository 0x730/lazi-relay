import org.jetbrains.kotlin.gradle.dsl.JvmTarget

/**
 * The protocol types the relay shares with the Lazi app: the mailbox protocol, custody
 * assertions and receipts, the sealed frame, relay enrollment and the envelope profiles.
 *
 * In the Lazi repository these files live in `shared-core` and `shared-artifacts`. The
 * export gathers exactly the ones the relay uses into this module and keeps their package
 * names, so the code is the same code. The list is `scripts/open-relay/allowlist.txt` in
 * that repository; PROVENANCE names the commit it came from.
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
        commonMain.dependencies {
            api(project(":shared-signing"))
        }
        jvmMain.dependencies {
            implementation(project.dependencies.platform(libs.bouncycastle.bom))
            implementation(libs.bouncycastle.prov)
        }
    }
}
