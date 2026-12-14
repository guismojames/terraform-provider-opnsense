# Hosts.
resource "opnsense_firewall_alias" "web_servers" {
  name        = "web_servers"
  type        = "host"
  content     = ["192.0.2.10", "192.0.2.11", "www.example.com"]
  description = "Web servers"
}

# Ports, with statistics.
resource "opnsense_firewall_alias" "web_ports" {
  name     = "web_ports"
  type     = "port"
  content  = ["80", "443", "8000:8080"]
  counters = true
}

# Countries, IPv4 only.
resource "opnsense_firewall_alias" "blocked_countries" {
  name    = "blocked_countries"
  type    = "geoip"
  content = ["KP", "IR"]
  proto   = ["IPv4"]
}

# Group of other aliases.
resource "opnsense_firewall_alias" "dmz" {
  name    = "dmz"
  type    = "networkgroup"
  content = [opnsense_firewall_alias.web_servers.name]
}
