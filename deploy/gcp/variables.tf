# What every cloud gets. "ownmail launch" fills these in; see README.md for use by hand.
variable "name" {
  description = "Name of the things in the cloud, such as mail-example-com"
  type        = string
}

variable "host" {
  description = "Name of the server, such as mail.example.com"
  type        = string
}

variable "region" {
  type    = string
  default = "europe-west3"
}

variable "size" {
  type    = string
  default = "e2-small"
}

variable "ssh_public_key" {
  type = string
}

variable "ssh_from" {
  description = "Who may reach the door for repairs (port 22)"
  type        = list(string)
  validation {
    condition     = length(var.ssh_from) > 0 && !contains(var.ssh_from, "0.0.0.0/0")
    error_message = "Name your own address, such as 203.0.113.7/32, not the whole internet."
  }
}

variable "user_data" {
  description = "First orders for the server, for cloud-init"
  type        = string
  sensitive   = true
}

variable "zone_id" {
  description = "Zone at Cloudflare"
  type        = string
}

variable "records" {
  description = "DNS entries besides the address of the server"
  type        = map(object({ type = string, name = string, content = string, priority = optional(number) }))
}

variable "reverse" {
  description = "Set the reverse entry. Clouds allow it only when the address entry can be seen, so this is a second step."
  type        = bool
  default     = false
}

locals {
  open_ports = { smtp = 25, web = 443, submissions = 465, imaps = 993 }
}

variable "project" {
  description = "Google Cloud project; it must have billing"
  type        = string
}
