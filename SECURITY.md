# Security Policy

## Supported versions

Only the latest released minor version receives security fixes while the
project is below `v1.0.0`.

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report vulnerabilities privately to the maintainers through Bitbucket
(direct message to the repository owner). Please include:

- the affected version and a description of the issue;
- steps to reproduce or a proof of concept;
- the potential impact (for example credential exposure or unintended firewall changes).

You should receive an acknowledgement within 7 days. A fix and a coordinated
disclosure date will be agreed with you.

## Scope notes

- Credentials (`api_key`, `api_secret`) are marked sensitive but are still
  stored in Terraform state: protect your state backend.
- `insecure = true` disables TLS verification and must only be used in labs.
