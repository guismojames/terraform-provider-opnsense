// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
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
	rules        map[string]map[string]string // UUID -> stored filter rules (API write format).
	reconfigures int
	applies      int
	nat          map[string]*fakeRuleStore    // Controller name ("d_nat") -> NAT rules.
	categories   map[string]map[string]string // UUID -> firewall category.
	ipsec        *fakeIPsec
	routes       *fakeRuleStore
	gateways     *fakeRuleStore
	netsnmp      *fakeNetsnmp
	// gatewayReconfigures counts the routing/settings/reconfigure calls.
	gatewayReconfigures int
	// routeReconfigures counts the routes/routes/reconfigure calls.
	routeReconfigures int
	server            *httptest.Server
}

func newFakeOPNsense(t *testing.T) *fakeOPNsense {
	t.Helper()

	f := &fakeOPNsense{aliases: map[string]map[string]string{}, rules: map[string]map[string]string{}, nat: newFakeNATStores(),
		categories: map[string]map[string]string{}, ipsec: newFakeIPsec(),
		routes: newFakeRoutes(), gateways: newFakeGateways(),
		netsnmp: newFakeNetsnmp(),
	}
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
	// Version 4 UUID, as OPNsense generates (Type::isUUID only accepts these).
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80

	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var aliasNamePattern = regexp.MustCompile(`^(_?[a-zA-Z][a-zA-Z0-9_]{0,30})$`)

func optionList(all []string, selected []string) any {
	out := map[string]any{}

	for _, o := range all {
		out[o] = map[string]any{"value": o, "selected": 0}
	}

	for _, s := range selected {
		out[s] = map[string]any{"value": s, "selected": 1}
	}

	// Like PHP's json_encode, keys "0", "1"... "n-1" give a JSON array.
	list := make([]any, len(out))
	for i := range list {
		opt, ok := out[strconv.Itoa(i)]
		if !ok {
			return out
		}

		list[i] = opt
	}

	if len(list) == 0 {
		return out
	}

	return list
}

func (f *fakeOPNsense) serve(w http.ResponseWriter, r *http.Request) {
	if user, pass, ok := r.BasicAuth(); !ok || user != "key" || pass != "secret" {
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/ipsec/"); ok {
		writeOPNsense(w, f.ipsec.serve(w, r, rest))

		return
	}

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/netsnmp/"); ok {
		writeOPNsense(w, f.netsnmp.serve(w, r, rest))

		return
	}

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/routing/settings/"); ok {
		writeOPNsense(w, f.serveGateways(w, r, rest))

		return
	}

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/routes/routes/"); ok {
		writeOPNsense(w, f.serveRoutes(w, r, rest))

		return
	}

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/firewall/category/"); ok {
		writeOPNsense(w, f.serveCategory(w, r, rest))

		return
	}

	for controller, store := range f.nat {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/api/firewall/"+controller+"/"); ok {
			writeOPNsense(w, store.serve(w, r, rest))

			return
		}
	}

	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/firewall/filter/"); ok {
		writeOPNsense(w, f.serveFilter(w, r, rest))

		return
	}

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

	writeOPNsense(w, out)
}

// writeOPNsense writes out with the same encoding as OPNsense:
// htmlspecialchars($json, ENT_NOQUOTES).
func writeOPNsense(w http.ResponseWriter, out any) {
	data, _ := json.Marshal(out)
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
			"proto":       optionList([]string{"IPv4", "IPv6"}, splitComma(a["proto"])),
			"categories":  optionList(nil, splitComma(a["categories"])),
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
