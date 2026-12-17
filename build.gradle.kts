// lazi-relay: exported from the Lazi repository. See PROVENANCE.
// Module configuration lives in each module's build.gradle.kts.

buildscript {
    dependencies {
        constraints {
            // The Lazi repository runs these plugins with gson 2.10.1, which its Android plugin
            // brings. Without the Android plugin Gradle would pick 2.8.9 here, an artifact that
            // build never vetted. The same version keeps every hash in
            // gradle/verification-metadata.xml equal to the source repository's.
            classpath("com.google.code.gson:gson:2.10.1")
        }
    }
}

plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.sqldelight) apply false
}
