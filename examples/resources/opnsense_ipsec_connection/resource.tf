resource "opnsense_ipsec_connection" "nav" {
  description      = "NAV site"
  ike_version      = "ikev2"
  proposals        = ["aes256gcm16-sha256-modp2048"]
  remote_addresses = ["198.51.100.1"]
  rekey_time       = 28800
  dpd_delay        = 10
}
