terraform {
  required_version = ">= 1.5"
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.72"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# Logins come from the environment, so they are in no file: CLOUDFLARE_API_TOKEN and
# HCLOUD_TOKEN.
provider "hcloud" {}
provider "cloudflare" {}

locals {
  address = hcloud_primary_ip.mail.ip_address
}

resource "hcloud_ssh_key" "mail" {
  name       = var.name
  public_key = var.ssh_public_key
}

# The address is separate, because its good name should outlive the server.
resource "hcloud_primary_ip" "mail" {
  name        = var.name
  type        = "ipv4"
  location    = var.region
  auto_delete = false
}

resource "hcloud_firewall" "mail" {
  name = var.name
  dynamic "rule" {
    for_each = local.open_ports
    content {
      description = rule.key
      direction   = "in"
      protocol    = "tcp"
      port        = tostring(rule.value)
      source_ips  = ["0.0.0.0/0", "::/0"]
    }
  }
  rule {
    description = "repairs"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.ssh_from
  }
}

resource "hcloud_server" "mail" {
  name         = var.name
  image        = "ubuntu-24.04"
  server_type  = var.size
  location     = var.region
  ssh_keys     = [hcloud_ssh_key.mail.id]
  firewall_ids = [hcloud_firewall.mail.id]
  user_data    = var.user_data
  public_net {
    ipv4         = hcloud_primary_ip.mail.id
    ipv6_enabled = false # mail from an address without a reverse entry is refused by many
  }
  lifecycle {
    prevent_destroy = true # your mail is on its disk
    ignore_changes  = [user_data, image, ssh_keys]
  }
}

resource "hcloud_rdns" "mail" {
  count         = var.reverse ? 1 : 0
  primary_ip_id = hcloud_primary_ip.mail.id
  ip_address    = local.address
  dns_ptr       = var.host
}

module "dns" {
  source  = "../dns"
  zone_id = var.zone_id
  host    = var.host
  address = local.address
  records = var.records
}

output "address" {
  value = local.address
}

output "reverse" {
  value = var.reverse
}
