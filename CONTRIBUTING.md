# Contributing

Thank you for your interest in this provider! Contributions of all kinds are welcome.

## Where to contribute

- **Pull requests and issues**: <https://bitbucket.org/open/terraform-provider-opnsense>
- The GitHub repository is a **read-only mirror** used to publish releases to
  the Terraform and OpenTofu registries. Pull requests opened there cannot be merged.

## Development setup

1. Install Go (version from [go.mod](go.mod)), Terraform or OpenTofu, and
   [golangci-lint](https://golangci-lint.run/) v2.
2. Clone the repository and run `make build`.
3. Read [ARCHITECTURE.md](ARCHITECTURE.md) for how the provider is built.

## Workflow

1. Create a branch from `main` (`feat/...`, `fix/...`, `docs/...`).
2. Make your change, with tests:
   - unit tests for any logic that can be tested without a firewall;
   - acceptance tests (`TestAcc...`) for every resource and data source.
3. Run `make fmt lint test generate` and commit the regenerated `docs/`.
4. Add an entry under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md).
5. Open a pull request against `main`.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/)
(`feat:`, `fix:`, `docs:`, `test:`, `chore:`, `refactor:`).

## Acceptance tests

Acceptance tests create, update and delete **real objects** on a firewall.
Never point them at a production instance.

```shell
export OPNSENSE_URI=https://opnsense-lab.example.com
export OPNSENSE_API_KEY=...
export OPNSENSE_API_SECRET=...
export OPNSENSE_INSECURE=true   # lab with a self-signed certificate only
make testacc
```

A disposable OPNsense VM (for example the official image on a local
hypervisor) is the recommended target.

## Repository constraints

- The repository is hosted on **Bitbucket Free**: Git LFS is not used and
  build minutes are limited. Never commit binaries, archives, state files or
  large media; keep Bitbucket Pipelines steps short.
- Never commit credentials, `*.tfvars` or `*.tfstate` files.

## Releasing (maintainers)

1. Move `## [Unreleased]` entries to a new `## [x.y.z] - YYYY-MM-DD` section.
2. Tag `vX.Y.Z` on `main` in Bitbucket and push the tag.
3. The pipeline mirrors the tag to GitHub, where GoReleaser builds and signs
   the release consumed by the registries.

## Code of Conduct

This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
