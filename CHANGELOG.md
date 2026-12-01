# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1]

### Added

- `DdiClient::add_attributes`, to add target attributes after the client is built. They go out on
  the next poll.

## [0.2.0]

### Added

- `Chunk::part` and `Chunk::name`: the software module's type key and name.
- `DeploymentBase::chunk(part)` and `Chunk::bundle_url`, for deployments with several modules.

### Changed

- `Chunk` has new public fields, so struct literals must set them.
- Deserializing a `Chunk` now requires `part` and `name`.

## [0.1.1]

### Changed

- `bundle_url` accepts a `download-http` link when its URL is itself https.

## [0.1.0]

### Added

- `DdiClient::poll`, returning a `Poll` with hawkBit's polling interval and the open `Action`: a
  deployment or a cancel request.
- `DdiClient::feedback`, `DdiClient::progress` and `DdiClient::cancel_feedback` to report on
  actions; `Execution` covers every DDI execution status, so a device can reject a cancel or finish a
  download-only action with `Downloaded`.
- Target attributes, sent on the first poll and whenever hawkBit asks again.
- Links returned by the server are followed on the base URL's scheme and host only, keeping just
  their path, so the token never leaves that host; `Token`'s `Debug` output hides the secret.
- `DeploymentBase::version` and `bundle_url` for single-module deployments; they return `None`
  rather than guess between several chunks. `bundle_url(suffix)` picks the one artifact whose file
  name ends with `suffix` (such as `".raucb"`), ignoring signatures and other files next to it, and
  only returns https.
- `DdiClient::with_agent` to supply a custom `ureq::Agent`, for example to trust a private CA.
- Serde models for the deployment base resource: `DeploymentBase`, `Deployment` (with its
  download/update `Handling` and `MaintenanceWindow`), `Chunk`, `Artifact` (with filename, size and
  `Hashes`), `ArtifactLinks` and `Link`.
