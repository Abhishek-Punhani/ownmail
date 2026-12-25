mock_provider "azurerm" {
  mock_resource "azurerm_public_ip" {
    defaults = { id = "/subscriptions/0/resourceGroups/m/providers/Microsoft.Network/publicIPAddresses/m", ip_address = "198.51.100.9" }
  }
  mock_resource "azurerm_subnet" {
    defaults = { id = "/subscriptions/0/resourceGroups/m/providers/Microsoft.Network/virtualNetworks/m/subnets/m" }
  }
  mock_resource "azurerm_network_interface" {
    defaults = { id = "/subscriptions/0/resourceGroups/m/providers/Microsoft.Network/networkInterfaces/m" }
  }
  mock_resource "azurerm_network_security_group" {
    defaults = { id = "/subscriptions/0/resourceGroups/m/providers/Microsoft.Network/networkSecurityGroups/m" }
  }
}
mock_provider "cloudflare" {}

variables {
  name           = "ownmail-box-example-com"
  host           = "mail.box.example.com"
  ssh_public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGPKSnRHlUCWDGpsDbNfcsPV/eTbVYSn2iJYgJWsGMqp ownmail"
  ssh_from       = ["203.0.113.7/32"]
  user_data      = "#cloud-config\n{}"
  zone_id        = "023e105f4ecef8ad9ca31a8372d0c353"
  records = {
    mx  = { type = "MX", name = "box.example.com", content = "mail.box.example.com", priority = 10 }
    spf = { type = "TXT", name = "box.example.com", content = "\"v=spf1 mx -all\"" }
  }
}

run "first" {
  command = apply
  assert {
    condition     = output.address == "198.51.100.9"
    error_message = "the address is lost on the way"
  }
  assert {
    condition     = module.dns.server.content == "198.51.100.9" && module.dns.server.proxied == false && length(module.dns.mail) == 2
    error_message = "wrong DNS entries"
  }
  assert {
    condition     = toset(flatten([for r in azurerm_network_security_group.mail.security_rule : r.destination_port_ranges if r.source_address_prefix == "*"])) == toset(["25", "443", "465", "993"])
    error_message = "other ports than 25, 443, 465 and 993 are open to everybody"
  }
  assert {
    condition     = flatten([for r in azurerm_network_security_group.mail.security_rule : tolist(r.source_address_prefixes) if r.destination_port_range == "22"]) == ["203.0.113.7/32"]
    error_message = "the door for repairs is open to others"
  }
  assert {
    condition     = azurerm_public_ip.mail.reverse_fqdn == null
    error_message = "the reverse entry came too early"
  }
}

run "reverse_entry_later" {
  command = apply
  variables {
    reverse = true
  }
  assert {
    condition     = azurerm_public_ip.mail.reverse_fqdn == "mail.box.example.com."
    error_message = "no reverse entry"
  }
}

run "whole_world_may_not_repair" {
  command = plan
  variables {
    ssh_from = ["0.0.0.0/0"]
  }
  expect_failures = [var.ssh_from]
}
