// Copyright (c) 2026 Jonathan Gentilhomme
// SPDX-License-Identifier: MPL-2.0

package provider

import (
	"net/http"
	"net/netip"
	"strings"
)

// Fake of routes/routes (System > Routes > Configuration), following
// Route.xml and Route.php of opnsense/core 26.7.

// fakeGatewayAddresses are the gateways of the fake firewall and their addresses.
var fakeGatewayAddresses = map[string]string{
	"Null4": "127.0.0.1", "Null6": "::1", "WAN_GW": "192.0.2.254", "WAN_GW6": "2001:db8::1",
}

func newFakeRoutes() *fakeRuleStore {
	gateways := make([]string, 0, len(fakeGatewayAddresses))
	for name := range fakeGatewayAddresses {
		gateways = append(gateways, name)
	}

	return &fakeRuleStore{rules: map[string]map[string]string{}, spec: fakeRuleSpec{
		object: "route", key: "route", noSequence: true,
		defaults: map[string]string{"enabled": "1"},
		options:  map[string][]string{"gateway": gateways},
		validate: func(_ string, route map[string]string) map[string]string {
			out := map[string]string{}

			prefix, err := netip.ParsePrefix(route["network"])
			if err != nil {
				out["route.network"] = "Specify a valid network matching the gateways ip protocol."
			}

			address, ok := fakeGatewayAddresses[route["gateway"]]
			if !ok {
				out["route.gateway"] = "Specify a valid gateway from the list matching the networks ip protocol."

				return out
			}

			// An IPv4 network may use an IPv6 gateway (RFC 5549), not the reverse.
			if err == nil && prefix.Addr().Is6() && !strings.Contains(address, ":") {
				out["route.gateway"] = "Specify a valid gateway from the list matching the networks ip protocol."
			}

			return out
		},
	}}
}

// serveRoutes answers the /api/routes/routes/ requests; rest is the path after it.
func (f *fakeOPNsense) serveRoutes(w http.ResponseWriter, r *http.Request, rest string) any {
	if rest == "reconfigure" && r.Method == http.MethodPost {
		f.routeReconfigures++

		return map[string]any{"status": "ok"}
	}

	return f.routes.serve(w, r, rest)
}
