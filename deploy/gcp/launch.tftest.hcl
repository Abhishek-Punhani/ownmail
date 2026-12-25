mock_provider "google" {
  mock_resource "google_compute_address" {
    defaults = { address = "198.51.100.9" }
  }
  mock_data "google_compute_zones" {
    defaults = { names = ["europe-west3-a", "europe-west3-b"] }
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
  project        = "my-project"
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
    condition     = toset(flatten([for a in google_compute_firewall.open.allow : a.ports])) == toset(["25", "443", "465", "993"])
    error_message = "other ports than 25, 443, 465 and 993 are open to everybody"
  }
  assert {
    condition     = google_compute_firewall.repairs.source_ranges == toset(["203.0.113.7/32"])
    error_message = "the door for repairs is open to others"
  }
  assert {
    condition     = google_compute_instance.mail.network_interface[0].access_config[0].public_ptr_domain_name != "mail.box.example.com."
    error_message = "the reverse entry came too early"
  }
}

run "reverse_entry_later" {
  command = apply
  variables {
    reverse = true
  }
  assert {
    condition     = google_compute_instance.mail.network_interface[0].access_config[0].public_ptr_domain_name == "mail.box.example.com."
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
