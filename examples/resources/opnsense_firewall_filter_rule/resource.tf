# Allow HTTPS from the LAN to the web servers alias.
resource "opnsense_firewall_alias" "web_servers" {
  name    = "web_servers"
  type    = "host"
  content = ["192.0.2.10", "192.0.2.11"]
}

resource "opnsense_firewall_filter_rule" "lan_to_web" {
  description      = "LAN to web servers (HTTPS)"
  sequence         = 100
  action           = "pass"
  interface        = ["lan"]
  protocol         = "TCP"
  source_net       = ["lan"]
  destination_net  = [opnsense_firewall_alias.web_servers.name]
  destination_port = "443"
  log              = true
}
