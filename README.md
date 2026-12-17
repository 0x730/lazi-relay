# lazi-relay

The relay behind [Lazi](https://lazi.0x730.com), an assistant for the residents of an apartment building. It carries messages between residents' devices that were encrypted on those devices. The relay holds the bytes until they are collected or expire, and has no key that could open them.

> **Provided as is, without warranty of any kind. You run it at your own risk. See [LICENSE](LICENSE).**
>
> **Oferit ca atare, fără nicio garanție. Îl folosești pe propriul risc. Vezi [LICENSE](LICENSE).**

This repository is published so the relay's claims can be checked in its code and tests. The Lazi apps are not part of it.

## What the relay keeps

The store is one SQLite file (`node/src/main/sqldelight/.../Mailbox.sq`, migrations beside it). For each message it keeps:

- the mailbox id;
- the sender's operation id;
- the opaque bytes and a digest of them;
- positions in the mailbox log;
- the time it arrived and the time it expires.

For a registered community it keeps the community id, the issuer's public `did:key`, the mailbox ids and the public half of the admission key. For a device route it keeps the route, its issuer and writers as public keys, and the origin it answers on.

It keeps no names, phone numbers, accounts or IP addresses. Rate limits are counted per mailbox, in memory only, and are forgotten on restart (`RateLimiter.kt`). Expired entries are refused on every read and removed by a periodic sweep.

The relay signs custody receipts with its own Ed25519 key. A client that pinned the relay's `did:key` can tell that the bytes it handed over were accepted, and in what order.

## Layout

| Module | What it is |
| --- | --- |
| `node/` | The relay: JDK HTTP server, SQLite store, admission, registration, quotas. Entry point `ro.asistentlocatar.node.RelayKt`. Sample self-host files under `node/deploy/` |
| `shared-signing/` | `did:key`, Ed25519, RFC 8785 canonical JSON, detached JWS |
| `relay-protocol/` | The protocol types the relay shares with the apps, under their original package names |
| `contracts/` | Test vectors the `shared-signing` tests read: the signing envelope (with `generate-vectors.py`, an independent Python implementation that makes them), the published JCS suite, a relay device-write request and a malformed Ed25519 input corpus |
| `licenses/` | Full texts of third-party licences named in [NOTICE](NOTICE) |

## Build and test

You need JDK 21. Gradle comes from the wrapper, pinned by version and SHA-256 in `gradle/wrapper/gradle-wrapper.properties`. Every dependency's SHA-256 is checked against `gradle/verification-metadata.xml`.

```sh
./gradlew build
```

## Run

```sh
./gradlew :node:installDist
export LAZI_RELAY_STORE=/var/lib/lazi-relay/data/mailbox.db
export LAZI_RELAY_KEY=/var/lib/lazi-relay/keys/service.seed
node/build/install/node/bin/node init-key   # once: creates the relay's signing key
node/build/install/node/bin/node
```

The relay refuses to start if the key file is missing, so it never quietly mints a new identity that pinned clients would see as a key change. Both directories must be private to the service user.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LAZI_RELAY_STORE` | required | SQLite store file |
| `LAZI_RELAY_KEY` | required | The relay's Ed25519 seed |
| `LAZI_RELAY_PORT` | `8730` | Listening port |
| `LAZI_RELAY_BIND` | `127.0.0.1` | `127.0.0.1`, `0.0.0.0`, `::1` or `::` |
| `LAZI_RELAY_OPERATOR_TOKEN` | unset | Enables `/admin/*` registration; at least 32 characters |
| `LAZI_RELAY_REQUIRE_REGISTRATION` | `false` | Accept messages only for registered communities |
| `LAZI_RELAY_SWEEP_SECONDS` | `900` | Expiry sweep interval |
| `LAZI_RELAY_DEVICE_ORIGIN` | unset | External HTTPS origin of the protected device profile (`/r/1/`); unset keeps it closed |
| `LAZI_RELAY_ROUTE_MAX_ENTRIES`, `LAZI_RELAY_ROUTE_MAX_BYTES` | see `Relay.kt` | Per-route capacity |

Terminate TLS in front of the relay and keep it on loopback. `node/deploy/` has a sample Caddyfile that keeps no access logs, a hardened systemd unit and a Containerfile. They are starting points; read them before you use them.

## Versions and provenance

Each release is exported from the Lazi repository at one exact commit, after that repository's own gate and review. `PROVENANCE` names the version, the source commit, the export date and a SHA-256 digest over every file in the tree. Releases are tagged `vX.Y.Z`.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## Licence

MIT, see [LICENSE](LICENSE). Third-party material in this tree and in the built relay is listed in [NOTICE](NOTICE).
