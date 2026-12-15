// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Generic fake of the NAT rule controllers (firewall/source_nat and
// firewall/d_nat), following opnsense/core 26.7. Rules are stored flat, with
// dotted keys for nested fields ("source.network"), and rendered back with
// option lists for option fields.

type fakeRuleSpec struct {
	object     string              // Command suffix, "Rule" when empty.
	key        string              // Envelope key, "rule" when empty.
	noSequence bool                // Items have no sequence field.
	defaults   map[string]string   // Model defaults of a new rule.
	options    map[string][]string // Option fields and their keys.
	multi      map[string]bool     // Option fields holding several keys.
	asList     map[string]bool     // Comma-separated text fields rendered as lists (AsList).
	lower      []string            // Fields lower-cased on save (ChangeCase).
	validate   func(id string, rule map[string]string) map[string]string
}

func (s fakeRuleSpec) objectName() string {
	if s.object == "" {
		return "Rule"
	}

	return s.object
}

func (s fakeRuleSpec) envelope() string {
	if s.key == "" {
		return "rule"
	}

	return s.key
}

type fakeRuleStore struct {
	spec    fakeRuleSpec
	rules   map[string]map[string]string
	applies int
}

func portsNeedTCPOrUDP(rule map[string]string, ports ...string) map[string]string {
	out := map[string]string{}

	for _, field := range ports {
		if strings.Contains(rule[field], ",") {
			out["rule."+field] = "Please specify a valid port number, well-known name, alias or range."
		}

		if rule[field] != "" && !slices.Contains([]string{"tcp", "udp", "tcp/udp"}, strings.ToLower(rule["protocol"])) {
			out["rule."+field] = "Ports are only valid for TCP or UDP type rules."
		}
	}

	return out
}

func newFakeNATStores() map[string]*fakeRuleStore {
	protocols := []string{"any", "TCP", "UDP", "TCP/UDP", "ICMP"}

	return map[string]*fakeRuleStore{
		"source_nat": {rules: map[string]map[string]string{}, spec: fakeRuleSpec{
			defaults: map[string]string{
				"enabled": "1", "nonat": "0", "ipprotocol": "inet", "protocol": "any", "source_net": "any",
				"source_not": "0", "destination_net": "any", "destination_not": "0", "log": "0",
				"staticnatport": "0",
			},
			options: map[string][]string{
				"interface": fakeInterfaces, "ipprotocol": {"inet", "inet6"}, "protocol": protocols,
				"categories": nil,
			},
			multi: map[string]bool{"categories": true},
			validate: func(_ string, rule map[string]string) map[string]string {
				out := portsNeedTCPOrUDP(rule, "source_port", "destination_port", "target_port")
				if !slices.Contains(fakeInterfaces, rule["interface"]) {
					out["rule.interface"] = "Option not in list."
				}

				return out
			},
		}},
		"one_to_one": {rules: map[string]map[string]string{}, spec: fakeRuleSpec{
			defaults: map[string]string{
				"enabled": "1", "log": "0", "interface": "wan", "type": "binat", "source_not": "0",
				"destination_net": "any", "destination_not": "0", "natreflection": "",
			},
			options: map[string][]string{
				"interface": fakeInterfaces, "type": {"binat", "nat"}, "natreflection": {"", "enable", "disable"},
				"categories": nil,
			},
			multi: map[string]bool{"categories": true},
			validate: func(_ string, rule map[string]string) map[string]string {
				out := map[string]string{}
				if rule["source_net"] == "" {
					out["rule.source_net"] = "This field is required."
				}

				if rule["external"] == "" || strings.ContainsAny(rule["external"], ",") {
					out["rule.external"] = "Please specify a valid network segment or IP address."
				}

				return out
			},
		}},
		"d_nat": {rules: map[string]map[string]string{}, spec: fakeRuleSpec{
			defaults: map[string]string{
				"disabled": "0", "nordr": "0", "source.not": "0", "destination.not": "0", "log": "0",
				"poolopts": "",
			},
			options: map[string][]string{
				"interface": fakeInterfaces, "ipprotocol": {"", "inet", "inet6", "inet46"},
				"protocol": {"", "tcp", "udp", "tcp/udp", "icmp"}, "natreflection": {"", "purenat", "disable"},
				"pass": {"", "pass", "rule"}, "poolopts": {"", "round-robin"},
			},
			multi: map[string]bool{"interface": true},
			lower: []string{"protocol"},
			validate: func(_ string, rule map[string]string) map[string]string {
				out := portsNeedTCPOrUDP(rule, "source.port", "destination.port", "local-port")
				if rule["nordr"] == "1" && rule["target"] != "" {
					out["rule.target"] = "Target must be empty when No RDR is set."
				}

				return out
			},
		}},
	}
}

// flatten turns {"source": {"network": "any"}} into {"source.network": "any"}.
func flatten(prefix string, in map[string]any, out map[string]string) {
	for k, v := range in {
		switch v := v.(type) {
		case map[string]any:
			flatten(prefix+k+".", v, out)
		case string:
			out[prefix+k] = v
		default:
			b, _ := json.Marshal(v)
			out[prefix+k] = string(b)
		}
	}
}

func (s *fakeRuleStore) serve(w http.ResponseWriter, r *http.Request, rest string) any {
	action, arg, _ := strings.Cut(rest, "/")
	object := s.spec.objectName()

	switch {
	case action == "add"+object && r.Method == http.MethodPost:
		return s.save(r, newUUID())
	case action == "set"+object && r.Method == http.MethodPost:
		if _, ok := s.rules[arg]; !ok {
			return map[string]any{"result": "failed"}
		}

		return s.save(r, arg)
	case action == "get"+object && r.Method == http.MethodGet:
		return s.get(arg)
	case action == "del"+object && r.Method == http.MethodPost:
		if _, ok := s.rules[arg]; !ok {
			return map[string]any{"result": "not found"}
		}

		delete(s.rules, arg)

		return map[string]any{"result": "deleted"}
	case action == "apply" && r.Method == http.MethodPost:
		s.applies++

		return map[string]any{"status": "OK\n\n"}
	default:
		w.WriteHeader(http.StatusNotFound)

		return map[string]any{"errorMessage": "Endpoint not found"}
	}
}

func (s *fakeRuleStore) save(r *http.Request, id string) map[string]any {
	var body map[string]map[string]any

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body[s.spec.envelope()] == nil {
		return map[string]any{"result": "failed"}
	}

	rule := map[string]string{}
	if old, ok := s.rules[id]; ok {
		maps.Copy(rule, old)
	} else {
		maps.Copy(rule, s.spec.defaults)
	}

	if _, ok := s.rules[id]; !ok && !s.spec.noSequence {
		next := 100
		for _, other := range s.rules {
			if n, _ := strconv.Atoi(other["sequence"]); n >= next {
				next = n + 100
			}
		}

		rule["sequence"] = strconv.Itoa(next)
	}

	flatten("", body[s.spec.envelope()], rule)

	for _, field := range s.spec.lower {
		rule[field] = strings.ToLower(rule[field])
	}

	validations := s.spec.validate(id, rule)

	for field, keys := range s.spec.options {
		if keys == nil {
			continue
		}

		for _, v := range splitComma(rule[field]) {
			if !slices.Contains(keys, v) {
				validations[s.spec.envelope()+"."+field] = "Option not in list."
			}
		}
	}

	if len(validations) > 0 {
		return map[string]any{"result": "failed", "validations": validations}
	}

	s.rules[id] = rule

	return map[string]any{"result": "saved", "uuid": id}
}

func (s *fakeRuleStore) get(id string) any {
	rule, ok := s.rules[id]
	if !ok {
		return []any{}
	}

	out := map[string]any{}

	for key, value := range rule {
		var rendered any = value

		if s.spec.asList[key] {
			rendered = optionList(nil, strings.Split(value, ","))
		} else if keys, isOption := s.spec.options[key]; isOption {
			selected := []string{value}
			if s.spec.multi[key] {
				selected = splitComma(value)
			}

			if keys == nil && len(selected) == 0 {
				rendered = []any{} // An empty option list is encoded as [].
			} else {
				rendered = optionList(keys, selected)
			}
		}

		node := out
		parts := strings.Split(key, ".")

		for _, part := range parts[:len(parts)-1] {
			child, _ := node[part].(map[string]any)
			if child == nil {
				child = map[string]any{}
				node[part] = child
			}

			node = child
		}

		node[parts[len(parts)-1]] = rendered
	}

	// Option fields never set are rendered with nothing selected.
	for key, keys := range s.spec.options {
		if _, set := rule[key]; !set && !strings.Contains(key, ".") {
			out[key] = optionList(keys, nil)
		}
	}

	return map[string]any{s.spec.envelope(): out}
}

// natRuleCount returns the number of rules of a NAT controller.
func (f *fakeOPNsense) natRuleCount(controller string) int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.nat[controller].rules)
}

// deleteNATRules deletes every rule of a NAT controller.
func (f *fakeOPNsense) deleteNATRules(controller string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	clear(f.nat[controller].rules)
}
