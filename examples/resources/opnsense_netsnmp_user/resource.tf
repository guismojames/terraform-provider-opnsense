variable "snmp_password" {
  type      = string
  sensitive = true
}

variable "snmp_encryption_key" {
  type      = string
  sensitive = true
}

# Read-only SNMPv3 user for the monitoring (SHA authentication, AES encryption).
resource "opnsense_netsnmp_user" "monitoring" {
  username       = "monitoring"
  password       = var.snmp_password
  encryption_key = var.snmp_encryption_key
}
