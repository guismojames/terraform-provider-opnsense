# Use a category managed elsewhere (web interface, another configuration).
data "opnsense_firewall_category" "nav" {
  name = "TMP-NAV"
}

resource "opnsense_firewall_alias" "nav_servers" {
  name       = "nav_servers"
  type       = "host"
  content    = ["192.0.2.20", "192.0.2.21"]
  categories = [data.opnsense_firewall_category.nav.id]
}
