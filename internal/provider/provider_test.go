// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
)

// testAccProtoV6ProviderFactories instantiates the provider during
// acceptance testing (resource.TestCase.ProtoV6ProviderFactories).
var testAccProtoV6ProviderFactories = map[string]func() (tfprotov6.ProviderServer, error){
	"opnsense": providerserver.NewProtocol6WithError(New("test")()),
}

func TestProviderServer(t *testing.T) {
	t.Parallel()

	if _, err := testAccProtoV6ProviderFactories["opnsense"](); err != nil {
		t.Fatalf("unexpected error creating provider server: %s", err)
	}
}

func TestProviderSchema(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	resp := &provider.SchemaResponse{}

	New("test")().Schema(ctx, provider.SchemaRequest{}, resp)

	if resp.Diagnostics.HasError() {
		t.Fatalf("schema diagnostics: %+v", resp.Diagnostics)
	}

	if diags := resp.Schema.ValidateImplementation(ctx); diags.HasError() {
		t.Fatalf("schema validation diagnostics: %+v", diags)
	}
}

// terraformBinaryProblem returns why terraform-plugin-testing cannot run the
// Terraform binary it would pick (TF_ACC_TERRAFORM_PATH, else "terraform" in
// PATH), or an empty string when that binary is usable. OpenTofu is
// rejected: terraform-plugin-testing only supports HashiCorp Terraform.
func terraformBinaryProblem(t *testing.T) string {
	t.Helper()

	source := "TF_ACC_TERRAFORM_PATH"
	bin := os.Getenv(source)

	if bin == "" {
		source = `"terraform" in PATH`

		var err error
		if bin, err = exec.LookPath("terraform"); err != nil {
			return "no terraform binary in PATH and TF_ACC_TERRAFORM_PATH is not set"
		}
	}

	out, err := exec.CommandContext(t.Context(), bin, "version").Output()
	if err != nil {
		return fmt.Sprintf("%s (%s): \"version\" failed: %s", source, bin, err)
	}

	if strings.Contains(string(out), "OpenTofu") {
		return fmt.Sprintf("%s (%s) is OpenTofu, which terraform-plugin-testing does not support: "+
			"set TF_ACC_TERRAFORM_PATH to a HashiCorp Terraform binary "+
			"(make testacc derives it from TF_DOCS_BIN_DIR)", source, bin)
	}

	return ""
}

// skipWithoutTerraform skips tests that need a usable HashiCorp Terraform
// binary (see terraformBinaryProblem).
func skipWithoutTerraform(t *testing.T) {
	t.Helper()

	if problem := terraformBinaryProblem(t); problem != "" {
		t.Skip(problem)
	}
}

// testAccPreCheck fails acceptance tests early, before any API call, when
// the OPNSENSE_* connection variables are missing or when the Terraform
// binary cannot run them.
func testAccPreCheck(t *testing.T) {
	t.Helper()

	for _, name := range []string{EnvURI, EnvAPIKey, EnvAPISecret} {
		if os.Getenv(name) == "" {
			t.Fatalf("%s must be set for acceptance tests", name)
		}
	}

	if problem := terraformBinaryProblem(t); problem != "" {
		t.Fatal(problem)
	}
}
