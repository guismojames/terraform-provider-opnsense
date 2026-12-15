// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// Fake of the os-net-snmp plugin (netsnmp/general, netsnmp/user and
// netsnmp/service), following General.xml, User.xml and the service
// controller base of OPNsense 26.7.

var (
	fakeSNMPUserName = regexp.MustCompile(`^[0-9a-zA-Z._\-]{1,64}$`)
	fakeSNMPSecret   = regexp.MustCompile(`^[0-9a-zA-Z._\-!$%/()+#=]{8,64}$`)
)

type fakeNetsnmp struct {
	general      map[string]string
	users        *fakeRuleStore
	reconfigures int
}

func newFakeNetsnmp() *fakeNetsnmp {
	users := &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
		object: "User", key: "user", noSequence: true,
		defaults: map[string]string{"enabled": "1", "readwrite": "0"},
		validate: func(_ string, u map[string]string) map[string]string {
			out := map[string]string{}
			if !fakeSNMPUserName.MatchString(u["username"]) {
				out["user.username"] = "Should be a string between 1 and 64 characters."
			}

			for _, field := range []string{"password", "enckey"} {
				if !fakeSNMPSecret.MatchString(u[field]) {
					out["user."+field] = "Should be a string between 8 and 64 characters."
				}
			}

			return out
		},
	}}

	return &fakeNetsnmp{
		general: map[string]string{
			"enabled": "0", "community": "", "syslocation": "", "syscontact": "", "l3visibility": "0",
			"versionoid": "0", "enableagentx": "0", "enableobservium": "0", "listen": "",
		},
		users: users,
	}
}

// serve answers the /api/netsnmp/ requests; rest is the path after it.
func (f *fakeNetsnmp) serve(w http.ResponseWriter, r *http.Request, rest string) any {
	switch {
	case rest == "general/get" && r.Method == http.MethodGet:
		out := map[string]any{}
		for k, v := range f.general {
			out[k] = v
		}

		listen := []string{}
		if f.general["listen"] != "" {
			listen = strings.Split(f.general["listen"], ",")
		}

		out["listen"] = optionList(nil, listen)
		if len(listen) == 0 {
			out["listen"] = map[string]any{"": map[string]any{"value": "", "selected": 1}}
		}

		return map[string]any{"general": out}
	case rest == "general/set" && r.Method == http.MethodPost:
		var body map[string]map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["general"] == nil {
			return map[string]any{"result": "failed"}
		}

		next := maps.Clone(f.general)
		maps.Copy(next, body["general"])

		validations := map[string]string{}
		if strings.ContainsAny(next["community"], " \t") {
			validations["general.community"] = "Text may not contain spaces."
		}

		for _, addr := range splitComma(next["listen"]) {
			if _, err := netip.ParseAddr(addr); err != nil {
				validations["general.listen"] = "Please specify a valid network segment or IP address."
			}
		}

		if len(validations) > 0 {
			return map[string]any{"result": "failed", "validations": validations}
		}

		f.general = next

		return map[string]any{"result": "saved"}
	case rest == "service/reconfigure" && r.Method == http.MethodPost:
		f.reconfigures++
		if f.general["enabled"] != "1" {
			return map[string]any{"status": "failed", "status_msg": `Service "netsnmp" failed to stop.`}
		}

		return map[string]any{"status": "ok"}
	case rest == "service/status":
		status := "running"
		if f.general["enabled"] != "1" {
			status = "disabled"
		}

		return map[string]any{"status": status}
	}

	if command, ok := strings.CutPrefix(rest, "user/"); ok {
		return f.users.serve(w, r, command)
	}

	w.WriteHeader(http.StatusNotFound)

	return map[string]any{"errorMessage": "Endpoint not found"}
}
