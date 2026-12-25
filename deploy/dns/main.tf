terraform {
  required_providers {
    cloudflare = {
      source = "cloudflare/cloudflare"
    }
  }
}

variable "zone_id" { type = string }
variable "host" { type = string }
variable "address" { type = string }
variable "records" {
  type = map(object({ type = string, name = string, content = string, priority = optional(number) }))
}

resource "cloudflare_dns_record" "server" {
  zone_id = var.zone_id
  type    = "A"
  name    = var.host
  content = var.address
  ttl     = 300
  proxied = false # Cloudflare's proxy does not pass mail on
  comment = "set by ownmail"
}

resource "cloudflare_dns_record" "mail" {
  for_each = var.records
  zone_id  = var.zone_id
  type     = each.value.type
  name     = each.value.name
  content  = each.value.content
  priority = each.value.priority
  ttl      = 300
  comment  = "set by ownmail"
}

output "server" {
  value = cloudflare_dns_record.server
}

output "mail" {
  value = cloudflare_dns_record.mail
}
