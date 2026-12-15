# Only the attributes set here are managed: the community and the other
# settings keep their value on the firewall.
resource "opnsense_netsnmp_general" "this" {
  enabled  = true
  location = "Paris, room 2"
  contact  = "network-team@example.com"
  listen   = ["10.180.0.253"]
}
