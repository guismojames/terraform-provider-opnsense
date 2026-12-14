resource "opnsense_firewall_category" "nav" {
  name  = "TMP-NAV"
  color = "1f77b4"
}

# Group a rule under the category.
resource "opnsense_firewall_filter_rule" "nav_https" {
  description      = "NAV to web servers (HTTPS)"
  interface        = ["opt3"]
  protocol         = "TCP"
  destination_port = "443"
  categories       = [opnsense_firewall_category.nav.id]
}
