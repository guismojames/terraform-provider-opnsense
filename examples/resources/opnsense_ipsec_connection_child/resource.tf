resource "opnsense_ipsec_connection_child" "nav" {
  connection_id   = opnsense_ipsec_connection.nav.id
  description     = "NAV LAN"
  local_networks  = ["10.10.0.0/16"]
  remote_networks = ["10.20.0.0/24"]
  esp_proposals   = ["aes256gcm16-modp2048"]
  start_action    = "trap"
}
