resource "opnsense_ipsec_connection_local" "nav" {
  connection_id = opnsense_ipsec_connection.nav.id
  auth          = "psk"
  identity      = opnsense_ipsec_pre_shared_key.nav.identity
}
