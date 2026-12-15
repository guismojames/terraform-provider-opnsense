# Router of a remote site on the LAN. It keeps the lowest priority and is not
# an upstream gateway: it never takes the default route.
resource "opnsense_routing_gateway" "site_b" {
  name        = "SITE_B_GW"
  interface   = "lan"
  gateway     = "10.0.0.254"
  description = "Router of site B"
}

resource "opnsense_routes_static_route" "site_b" {
  network     = "10.20.0.0/16"
  gateway     = opnsense_routing_gateway.site_b.name
  description = "Site B"
}
