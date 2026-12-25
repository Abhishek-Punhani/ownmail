mock_provider "aws" {
  mock_resource "aws_eip" {
    defaults = { id = "eipalloc-1", allocation_id = "eipalloc-1", public_ip = "198.51.100.9" }
  }
  mock_data "aws_ami" {
    defaults = { id = "ami-0123456789abcdef0" }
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
    condition     = toset([for r in aws_vpc_security_group_ingress_rule.open : tostring(r.from_port) if r.cidr_ipv4 == "0.0.0.0/0" && r.from_port == r.to_port]) == toset(["25", "443", "465", "993"])
    error_message = "other ports than 25, 443, 465 and 993 are open to everybody"
  }
  assert {
    condition     = [for r in aws_vpc_security_group_ingress_rule.repairs : "${r.from_port} ${r.cidr_ipv4}"] == ["22 203.0.113.7/32"]
    error_message = "the door for repairs is open to others"
  }
  assert {
    condition     = length(aws_eip_domain_name.mail) == 0
    error_message = "the reverse entry came too early"
  }
}

run "reverse_entry_later" {
  command = apply
  variables {
    reverse = true
  }
  assert {
    condition     = aws_eip_domain_name.mail[0].domain_name == "mail.box.example.com"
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
