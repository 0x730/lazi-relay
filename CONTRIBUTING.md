# Contributing

Issues and pull requests are welcome and are read.

This repository is an export. The relay is developed inside the Lazi repository, and each release here is one commit exported from it (see `PROVENANCE`). So a pull request is not merged here. An accepted change is applied in the Lazi repository, credited to you in that commit, and appears in the next release. The pull request is then closed with a link to that release.

Contributions are accepted under the MIT licence of this repository.

Before you open a pull request, run `./gradlew build`. Changes to what the relay stores, or to what it can learn about its users, need a test that shows the property they keep.
