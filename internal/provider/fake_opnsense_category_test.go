// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

// Firewall category endpoints of the fake OPNsense API (firewall/category),
// following opnsense/core 26.7: unique names without comma, optional color
// of 6 hexadecimal digits, getItem answers [] for an unknown UUID.

var fakeColorPattern = regexp.MustCompile(`^[0-9a-fA-F]{6}$`)

func (f *fakeOPNsense) addCategory(name, color string) string {
	f.mu.Lock()
	defer f.mu.Unlock()

	id := newUUID()
	f.categories[id] = map[string]string{"name": name, "color": color, "auto": "0"}

	return id
}

func (f *fakeOPNsense) categoryCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.categories)
}

func (f *fakeOPNsense) serveCategory(w http.ResponseWriter, r *http.Request, rest string) any {
	action, arg, _ := strings.Cut(rest, "/")

	switch {
	case action == "searchItem":
		out := []map[string]string{}
		for id, c := range f.categories {
			out = append(out, map[string]string{"uuid": id, "name": c["name"], "color": c["color"], "auto": c["auto"]})
		}

		return map[string]any{"rows": out, "total": len(out)}
	case action == "getItem" && r.Method == http.MethodGet:
		c, ok := f.categories[arg]
		if !ok {
			return []any{}
		}

		return map[string]any{"category": c}
	case (action == "addItem" || action == "setItem") && r.Method == http.MethodPost:
		id := arg
		if action == "addItem" {
			id = newUUID()
		} else if _, ok := f.categories[id]; !ok {
			return map[string]any{"result": "failed"}
		}

		var body struct {
			Category map[string]string `json:"category"`
		}

		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Category == nil {
			return map[string]any{"result": "failed"}
		}

		c := body.Category
		validations := map[string]string{}

		if c["name"] == "" || strings.Contains(c["name"], ",") {
			validations["category.name"] = "Invalid name."
		}

		for other, o := range f.categories {
			if other != id && o["name"] == c["name"] {
				validations["category.name"] = "A category with this name already exists."
			}
		}

		if c["color"] != "" && !fakeColorPattern.MatchString(c["color"]) {
			validations["category.color"] = "A valid color code consists of 6 hex digits."
		}

		if len(validations) > 0 {
			return map[string]any{"result": "failed", "validations": validations}
		}

		c["auto"] = "0"
		f.categories[id] = c

		return map[string]any{"result": "saved", "uuid": id}
	case action == "delItem" && r.Method == http.MethodPost:
		if _, ok := f.categories[arg]; !ok {
			return map[string]any{"result": "not found"}
		}

		delete(f.categories, arg)

		return map[string]any{"result": "deleted"}
	default:
		w.WriteHeader(http.StatusNotFound)

		return map[string]any{"errorMessage": "Endpoint not found"}
	}
}
