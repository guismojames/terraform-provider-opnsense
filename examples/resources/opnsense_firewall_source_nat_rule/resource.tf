# Outbound NAT rules are used in the Hybrid and Manual outbound NAT modes.

# Translate the LAN to the WAN address.
resource "opnsense_firewall_source_nat_rule" "lan_out" {
  description = "LAN to Internet"
  interface   = "wan"
  source_net  = "lan"
  target      = "wanip"
}

# Do not translate the traffic to a site-to-site VPN peer.
resource "opnsense_firewall_source_nat_rule" "no_nat_vpn" {
  description     = "No NAT to the VPN peer network"
  sequence        = 10
  interface       = "wan"
  source_net      = "lan"
  destination_net = "198.51.100.0/24"
  no_nat          = true
}
