// lazi-relay: exported from the Lazi repository. See PROVENANCE.
pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        mavenCentral()
    }
}

rootProject.name = "lazi-relay"

include(":shared-signing")
include(":relay-protocol")
include(":node")
