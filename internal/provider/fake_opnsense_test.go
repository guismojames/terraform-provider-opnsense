// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// fakeOPNsense is an in-memory imitation of the OPNsense API endpoints used
// by the provider, following the behaviour of opnsense/core: option lists in
// getItem answers, getItem on the alias controller never answering an empty
// object, htmlspecialchars() applied to the JSON output.
type fakeOPNsense struct {
	mu           sync.Mutex
	aliases      map[string]map[string]string // UUID -> stored fields (API write format).
	reconfigures int
	server       *httptest.Server
}

func newFakeOPNsense(t *testing.T) *fakeOPNsense {
	t.Helper()

	f := &fakeOPNsense{aliases: map[string]map[string]string{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)

	return f
}

// providerConfig returns an HCL provider block pointing to the fake API.
func (f *fakeOPNsense) providerConfig() string {
	return fmt.Sprintf(`
provider "opnsense" {
  uri        = %q
  api_key    = "key"
  api_secret = "secret"
}
`, f.server.URL)
}

func (f *fakeOPNsense) aliasCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.aliases)
}

func (f *fakeOPNsense) deleteAliasNamed(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for id, a := range f.aliases {
		if a["name"] == name {
			delete(f.aliases, id)
		}
	}
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)

	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var aliasNamePattern = regexp.MustCompile(`^(_?[a-zA-Z][a-zA-Z0-9_]{0,30})$`)

func optionList(all []string, selected []string) map[string]any {
	out := map[string]any{}

	for _, o := range all {
		out[o] = map[string]any{"value": o, "selected": 0}
	}

	for _, s := range selected {
		out[s] = map[string]any{"value": s, "selected": 1}
	}

	return out
}

func split(s, sep string) []string {
	if s == "" {
		return nil
	}

	return strings.Split(s, sep)
}

func (f *fakeOPNsense) serve(w http.ResponseWriter, r *http.Request) {
	if user, pass, ok := r.BasicAuth(); !ok || user != "key" || pass != "secret" {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/firewall/alias/"), "/")
	action, arg := parts[0], ""

	if len(parts) > 1 {
		arg = parts[1]
	}

	var out any

	switch {
	case action == "addItem" && r.Method == http.MethodPost:
		out = f.save(r, newUUID())
	case action == "setItem" && r.Method == http.MethodPost:
		if _, ok := f.aliases[arg]; !ok {
			out = map[string]any{"result": "failed"}
		} else {
			out = f.save(r, arg)
		}
	case action == "getItem" && r.Method == http.MethodGet:
		out = f.getItem(arg)
	case action == "delItem" && r.Method == http.MethodPost:
		if _, ok := f.aliases[arg]; ok {
			delete(f.aliases, arg)
			out = map[string]any{"result": "deleted"}
		} else {
			out = map[string]any{"result": "not found"}
		}
	case action == "getAliasUUID" && r.Method == http.MethodGet:
		out = []any{}

		for id, a := range f.aliases {
			if a["name"] == arg {
				out = map[string]any{"uuid": id}
			}
		}
	case action == "reconfigure" && r.Method == http.MethodPost:
		f.reconfigures++
		out = map[string]any{"status": "ok"}
	default:
		w.WriteHeader(http.StatusNotFound)
		out = map[string]any{"errorMessage": "Endpoint not found"}
	}

	data, _ := json.Marshal(out)
	// Same encoding as OPNsense: htmlspecialchars($json, ENT_NOQUOTES).
	escaped := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(string(data))
	_, _ = w.Write([]byte(escaped))
}

func (f *fakeOPNsense) save(r *http.Request, id string) map[string]any {
	var body struct {
		Alias map[string]string `json:"alias"`
	}

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Alias == nil {
		return map[string]any{"result": "failed"}
	}

	a := body.Alias
	validations := map[string]string{}

	if !aliasNamePattern.MatchString(a["name"]) {
		validations["alias.name"] = "The name must start with a letter or single underscore..."
	}

	for other, o := range f.aliases {
		if other != id && o["name"] == a["name"] {
			validations["alias.name"] = "An alias with this name already exists."
		}
	}

	if len(validations) > 0 {
		return map[string]any{"result": "failed", "validations": validations}
	}

	f.aliases[id] = a

	return map[string]any{"result": "saved", "uuid": id}
}

func (f *fakeOPNsense) getItem(id string) map[string]any {
	item := map[string]any{}

	a, found := f.aliases[id]
	if found {
		// An empty content is exploded as [""] by AliasContentField.
		content := strings.Split(a["content"], "\n")
		item = map[string]any{
			"enabled":     a["enabled"],
			"name":        a["name"],
			"type":        optionList(aliasTypes, []string{a["type"]}),
			"content":     optionList(nil, content),
			"description": a["description"],
			"counters":    a["counters"],
			"proto":       optionList([]string{"IPv4", "IPv6"}, split(a["proto"], ",")),
			"categories":  optionList(nil, split(a["categories"], ",")),
		}
	}

	// The controller always lists the other aliases as unselected content.
	content, _ := item["content"].(map[string]any)
	if content == nil {
		content = map[string]any{}
		item["content"] = content
	}

	for other, o := range f.aliases {
		if other != id {
			content[o["name"]] = map[string]any{"value": o["name"], "selected": 0}
		}
	}

	return map[string]any{"alias": item}
}

// skipWithoutTerraform skips tests that need a HashiCorp Terraform binary:
// terraform-plugin-testing does not work with OpenTofu. Point
// TF_ACC_TERRAFORM_PATH to a Terraform binary when "terraform" is OpenTofu.
func skipWithoutTerraform(t *testing.T) {
	t.Helper()

	if os.Getenv("TF_ACC_TERRAFORM_PATH") != "" {
		return
	}

	bin, err := exec.LookPath("terraform")
	if err != nil {
		t.Skip("no terraform binary in PATH and TF_ACC_TERRAFORM_PATH not set")
	}

	out, err := exec.CommandContext(t.Context(), bin, "version").Output()
	if err != nil || strings.Contains(string(out), "OpenTofu") {
		t.Skip("\"terraform\" in PATH is not HashiCorp Terraform: set TF_ACC_TERRAFORM_PATH")
	}
}
