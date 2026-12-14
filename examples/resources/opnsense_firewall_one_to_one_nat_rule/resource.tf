data "opnsense_firewall_category" "nav" {
  name = "TMP-NAV"
}

# Expose the 10.20.0.0/24 network as 192.0.2.0/24 through the IPsec tunnels.
resource "opnsense_firewall_one_to_one_nat_rule" "nav_over_ipsec" {
  description = "NAV network over IPsec"
  interface   = "enc0"
  source_net  = "10.20.0.0/24"
  external    = "192.0.2.0"
  categories  = [data.opnsense_firewall_category.nav.id]
}
