# Send a remote site network through the VPC router gateway.
resource "opnsense_routes_static_route" "site_b" {
  network     = "10.20.0.0/16"
  gateway     = "VPC_OUT"
  description = "Site B through the VPC router"
}

# Blackhole route: Null4 discards the traffic.
resource "opnsense_routes_static_route" "blackhole" {
  network     = "198.51.100.0/24"
  gateway     = "Null4"
  description = "Discarded"
}
