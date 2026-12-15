variable "nav_psk" {
  type      = string
  sensitive = true
}

resource "opnsense_ipsec_pre_shared_key" "nav" {
  identity        = "hub.example.com"
  remote_identity = "nav.example.com"
  key             = var.nav_psk
  description     = "NAV site"
}
