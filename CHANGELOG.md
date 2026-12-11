# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Sections used: `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security`.
Prefix entries with the resource or data source name when relevant, for example
`resource/opnsense_xxx: ...`.

## [Unreleased]

### Added

- Initial provider skeleton (Terraform Plugin Framework, protocol 6).
- Provider configuration: `uri`, `api_key`, `api_secret`, `insecure`, with
  `OPNSENSE_*` environment variable fallbacks.

[Unreleased]: https://bitbucket.org/open/terraform-provider-opnsense/commits/
