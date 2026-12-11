# Examples

This directory contains examples that are mostly used for documentation, but
can also be run/tested manually via the Terraform or OpenTofu CLI.

The document generation tool (`make generate`) looks for files in the
following locations by default. All other `*.tf` files besides the ones
below can be created and used for manual testing.

- **provider/provider.tf**: example file for the provider index page
- **data-sources/`full data source name`/data-source.tf**: example file for the named data source page
- **resources/`full resource name`/resource.tf**: example file for the named resource page
- **resources/`full resource name`/import.sh**: import example for the named resource page
