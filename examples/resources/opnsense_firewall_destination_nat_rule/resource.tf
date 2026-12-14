# Forward HTTPS on the WAN address to an internal web server, with an
# implicit filter rule letting the traffic in.
resource "opnsense_firewall_destination_nat_rule" "https" {
  description             = "HTTPS to the web server"
  interface               = ["wan"]
  ip_protocol             = "inet"
  protocol                = "tcp"
  destination_net         = "wanip"
  destination_port        = "443"
  target                  = "192.0.2.10"
  local_port              = "443"
  filter_rule_association = "pass"
}
