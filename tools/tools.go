// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

//go:build generate

package tools

import (
	_ "github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs"
)

// Format Terraform code used in the documentation examples.
//go:generate terraform fmt -recursive ../examples/

// Generate the Registry documentation in ../docs from the schema, ../examples and ../templates.
// tfplugindocs needs HashiCorp Terraform (not OpenTofu) in PATH: see TF_DOCS_BIN_DIR in ../GNUmakefile.
//go:generate go run github.com/hashicorp/terraform-plugin-docs/cmd/tfplugindocs generate --provider-dir .. -provider-name opnsense
