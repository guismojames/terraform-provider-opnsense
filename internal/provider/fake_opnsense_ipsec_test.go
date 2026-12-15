// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Fake of the IPsec controllers (ipsec/connections, ipsec/pre_shared_keys
// and ipsec/service/reconfigure), following Swanctl.xml and IPsec.xml of
// opnsense/core 26.7.

type fakeIPsec struct {
	connections  *fakeRuleStore
	children     map[string]*fakeRuleStore // Object name ("Local", "Remote", "Child") -> store.
	keys         *fakeRuleStore
	reconfigures int
	enabled      bool // IPsec service enabled (VPN > IPsec > Connections, "Enable IPsec").
}

var (
	fakeIKEProposals = []string{"default", "aes256gcm16-sha256-modp2048", "aes256-sha256-modp2048"}
	fakeESPProposals = []string{"default", "aes256gcm16-modp2048", "aes256-sha256-modp2048"}
	fakeAuthMethods  = []string{"psk", "pubkey", "eap-tls", "eap-mschapv2", "xauth-pam", "eap-radius"}
)

func intBetween(value string, minimum, maximum int) bool {
	n, err := strconv.Atoi(value)

	return err == nil && n >= minimum && n <= maximum
}

func newFakeIPsec() *fakeIPsec {
	f := &fakeIPsec{children: map[string]*fakeRuleStore{}}

	f.connections = &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
		object: "Connection", key: "connection", noSequence: true,
		defaults: map[string]string{
			"enabled": "1", "proposals": "default", "unique": "no", "aggressive": "0", "version": "0",
			"mobike": "1", "encap": "0", "send_certreq": "1",
		},
		options: map[string][]string{
			"proposals": fakeIKEProposals, "unique": {"no", "never", "keep", "replace"}, "version": {"0", "1", "2"},
			"local_port": {"", "4500"}, "remote_port": {"", "4500"}, "pools": nil,
			"send_cert": {"", "ifasked", "never", "always"},
		},
		multi:  map[string]bool{"proposals": true, "pools": true},
		asList: map[string]bool{"local_addrs": true, "remote_addrs": true},
		validate: func(_ string, c map[string]string) map[string]string {
			out := map[string]string{}
			if c["description"] == "" {
				out["connection.description"] = "This field is required."
			}

			if c["dpd_delay"] != "" && !intBetween(c["dpd_delay"], 0, 500000) {
				out["connection.dpd_delay"] = "Value should be between 0 and 500000."
			}

			return out
		},
	}}

	connectionExists := func(object string) func(string, map[string]string) map[string]string {
		key := strings.ToLower(object)

		return func(_ string, item map[string]string) map[string]string {
			out := map[string]string{}
			if _, ok := f.connections.rules[item["connection"]]; !ok {
				out[key+".connection"] = "Option not in list."
			}

			if key != "child" && !intBetween(item["round"], 0, 10) {
				out[key+".round"] = "Value should be between 0 and 10."
			}

			if item["reqid"] != "" && !intBetween(item["reqid"], 1, 65535) {
				out[key+".reqid"] = "Value should be between 1 and 65535."
			}

			return out
		}
	}

	for _, object := range []string{"Local", "Remote"} {
		options := map[string][]string{"connection": nil, "auth": fakeAuthMethods, "certs": nil, "pubkeys": nil}
		multi := map[string]bool{"certs": true, "pubkeys": true}

		if object == "Remote" {
			options["groups"], options["cacerts"] = nil, nil
			multi["groups"], multi["cacerts"] = true, true
		}

		f.children[object] = &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
			object: object, key: strings.ToLower(object), noSequence: true,
			defaults: map[string]string{"enabled": "1", "round": "0", "auth": "psk"},
			options:  options, multi: multi, validate: connectionExists(object),
		}}
	}

	f.children["Child"] = &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
		object: "Child", key: "child", noSequence: true,
		defaults: map[string]string{
			"enabled": "1", "esp_proposals": "default", "sha256_96": "0", "start_action": "start",
			"close_action": "none", "dpd_action": "clear", "mode": "tunnel", "policies": "1", "rekey_time": "3600",
		},
		options: map[string][]string{
			"connection": nil, "esp_proposals": fakeESPProposals,
			"start_action": {"none", "trap|start", "route", "start", "trap"},
			"close_action": {"none", "trap", "start"}, "dpd_action": {"clear", "trap", "start"},
			"mode": {"tunnel", "transport", "pass", "drop"},
		},
		multi:    map[string]bool{"esp_proposals": true},
		asList:   map[string]bool{"local_ts": true, "remote_ts": true},
		validate: connectionExists("Child"),
	}}

	f.keys = &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
		object: "Item", key: "preSharedKey", noSequence: true,
		defaults: map[string]string{"keyType": "PSK"},
		options:  map[string][]string{"keyType": {"PSK", "EAP"}},
		validate: func(id string, k map[string]string) map[string]string {
			out := map[string]string{}
			if k["ident"] == "" {
				out["preSharedKey.ident"] = "This field is required."
			}

			for other, o := range f.keys.rules {
				if other != id && o["ident"] == k["ident"] && o["remote_ident"] == k["remote_ident"] {
					out["preSharedKey.ident"] = "Another entry with the same identifier already exists."
				}
			}

			return out
		},
	}}

	return f
}

// serve answers the /api/ipsec/ requests; rest is the path after it.
func (f *fakeIPsec) serve(w http.ResponseWriter, r *http.Request, rest string) any {
	if rest == "service/reconfigure" && r.Method == http.MethodPost {
		f.reconfigures++

		// While IPsec is disabled, the configuration is generated but
		// stopping the stopped service fails.
		if !f.enabled {
			return map[string]any{"status": "failed", "status_msg": `Service "ipsec" failed to stop.`}
		}

		return map[string]any{"status": "ok"}
	}

	if rest == "connections/isEnabled" {
		return map[string]any{"enabled": f.enabled}
	}

	if command, ok := strings.CutPrefix(rest, "pre_shared_keys/"); ok {
		return f.keys.serve(w, r, command)
	}

	command, ok := strings.CutPrefix(rest, "connections/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)

		return map[string]any{"errorMessage": "Endpoint not found"}
	}

	action, arg, _ := strings.Cut(command, "/")

	// delConnection also deletes the authentications and children of the connection.
	if action == "delConnection" && r.Method == http.MethodPost {
		if _, exists := f.connections.rules[arg]; exists {
			for _, store := range f.children {
				for id, item := range store.rules {
					if item["connection"] == arg {
						delete(store.rules, id)
					}
				}
			}
		}
	}

	for object, store := range f.children {
		if strings.HasSuffix(action, object) && !strings.HasSuffix(action, "Connection") {
			return store.serve(w, r, command)
		}
	}

	return f.connections.serve(w, r, command)
}

// ipsecCount returns the number of items of an IPsec object ("Connection",
// "Local", "Remote", "Child" or "Item" for the pre-shared keys).
func (f *fakeOPNsense) ipsecCount(object string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch object {
	case "Connection":
		return len(f.ipsec.connections.rules)
	case "Item":
		return len(f.ipsec.keys.rules)
	default:
		return len(f.ipsec.children[object].rules)
	}
}

// ipsecItems returns the IDs of the items of an IPsec object, sorted.
func (f *fakeOPNsense) ipsecItems(object string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	store := f.ipsec.children[object]
	if object == "Connection" {
		store = f.ipsec.connections
	}

	ids := []string{}
	for id := range store.rules {
		ids = append(ids, id)
	}

	slices.Sort(ids)

	return ids
}
