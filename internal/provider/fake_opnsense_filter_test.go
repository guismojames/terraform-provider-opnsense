// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Firewall filter rule endpoints of the fake OPNsense API (firewall/filter),
// following opnsense/core 26.7: getRule answers [] for an unknown UUID,
// addRule picks the next free sequence, setRule keeps the fields it is not
// sent, apply answers the raw configd output.

var (
	fakeInterfaces = []string{"lan", "wan", "opt1"}
	fakeGateways   = []string{"", "WAN_GW"}
	fakeProtocols  = []string{"any", "TCP", "UDP", "TCP/UDP", "ICMP"}
)

// ruleDefaults are the model defaults of a new rule (Filter.xml).
var ruleDefaults = map[string]string{
	"enabled": "1", "action": "pass", "quick": "1", "interfacenot": "0", "direction": "in",
	"ipprotocol": "inet", "protocol": "any", "source_net": "any", "source_not": "0",
	"destination_net": "any", "destination_not": "0", "log": "0", "statetype": "keep",
}

func (f *fakeOPNsense) ruleCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.rules)
}

func (f *fakeOPNsense) deleteRulesDescribed(description string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	for id, rule := range f.rules {
		if rule["description"] == description {
			delete(f.rules, id)
		}
	}
}

func (f *fakeOPNsense) serveFilter(w http.ResponseWriter, r *http.Request, rest string) any {
	action, arg, _ := strings.Cut(rest, "/")

	switch {
	case action == "addRule" && r.Method == http.MethodPost:
		return f.saveRule(r, newUUID())
	case action == "setRule" && r.Method == http.MethodPost:
		if _, ok := f.rules[arg]; !ok {
			return map[string]any{"result": "failed"}
		}

		return f.saveRule(r, arg)
	case action == "getRule" && r.Method == http.MethodGet:
		return f.getRule(arg)
	case action == "delRule" && r.Method == http.MethodPost:
		if _, ok := f.rules[arg]; !ok {
			return map[string]any{"result": "not found"}
		}

		delete(f.rules, arg)

		return map[string]any{"result": "deleted"}
	case action == "apply" && r.Method == http.MethodPost:
		f.applies++

		return map[string]any{"status": "OK\n\n"}
	default:
		w.WriteHeader(http.StatusNotFound)

		return map[string]any{"errorMessage": "Endpoint not found"}
	}
}

func (f *fakeOPNsense) nextSequence() int {
	next := 1

	for _, rule := range f.rules {
		if n, _ := strconv.Atoi(rule["sequence"]); n >= next {
			next = n + 1
		}
	}

	return next
}

func (f *fakeOPNsense) saveRule(r *http.Request, id string) map[string]any {
	var body struct {
		Rule map[string]string `json:"rule"`
	}

	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Rule == nil {
		return map[string]any{"result": "failed"}
	}

	rule, exists := f.rules[id]
	if !exists {
		rule = map[string]string{"sequence": strconv.Itoa(f.nextSequence())}
		for k, v := range ruleDefaults {
			rule[k] = v
		}
	}

	merged := map[string]string{}
	for k, v := range rule {
		merged[k] = v
	}

	for k, v := range body.Rule {
		merged[k] = v
	}

	validations := map[string]string{}

	for _, ifname := range splitComma(merged["interface"]) {
		if !slices.Contains(fakeInterfaces, ifname) {
			validations["rule.interface"] = "Option not in list."
		}
	}

	for _, field := range []string{"source_port", "destination_port"} {
		if strings.Contains(merged[field], ",") { // PortField without Multiple.
			validations["rule."+field] = "Please specify a valid portnumber, name, alias or range."
		}
	}

	if n, err := strconv.Atoi(merged["sequence"]); err != nil || n < 1 || n > 999999 {
		validations["rule.sequence"] = "Sequence shall be between 1 and 999999."
	}

	if !slices.Contains([]string{"pass", "block", "reject"}, merged["action"]) {
		validations["rule.action"] = "Option not in list."
	}

	if len(validations) > 0 {
		return map[string]any{"result": "failed", "validations": validations}
	}

	f.rules[id] = merged

	return map[string]any{"result": "saved", "uuid": id}
}

func (f *fakeOPNsense) getRule(id string) any {
	rule, ok := f.rules[id]
	if !ok {
		return []any{}
	}

	categories := any([]any{}) // An empty option list is encoded as [].
	if c := splitComma(rule["categories"]); len(c) > 0 {
		categories = optionList(nil, c)
	}

	return map[string]any{"rule": map[string]any{
		"enabled":          rule["enabled"],
		"statetype":        optionList([]string{"keep", "sloppy", "none"}, []string{rule["statetype"]}),
		"sequence":         rule["sequence"],
		"action":           optionList([]string{"pass", "block", "reject"}, []string{rule["action"]}),
		"quick":            rule["quick"],
		"interfacenot":     rule["interfacenot"],
		"interface":        optionList(fakeInterfaces, splitComma(rule["interface"])),
		"direction":        optionList([]string{"in", "out", "any"}, []string{rule["direction"]}),
		"ipprotocol":       optionList([]string{"inet", "inet6", "inet46"}, []string{rule["ipprotocol"]}),
		"protocol":         optionList(fakeProtocols, []string{rule["protocol"]}),
		"source_net":       rule["source_net"],
		"source_not":       rule["source_not"],
		"source_port":      rule["source_port"],
		"destination_net":  rule["destination_net"],
		"destination_not":  rule["destination_not"],
		"destination_port": rule["destination_port"],
		"gateway":          optionList(fakeGateways, []string{rule["gateway"]}),
		"log":              rule["log"],
		"categories":       categories,
		"description":      rule["description"],
	}}
}
