terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# Logins come from the environment, so they are in no file: CLOUDFLARE_API_TOKEN and
# GOOGLE_CREDENTIALS,
# or the login of "gcloud auth application-default login".
provider "google" {
  project = var.project
  region  = var.region
}
provider "cloudflare" {}

locals {
  address = google_compute_address.mail.address
}

resource "google_project_service" "compute" {
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

resource "google_compute_network" "mail" {
  name                    = var.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.compute]
}

resource "google_compute_subnetwork" "mail" {
  name          = var.name
  network       = google_compute_network.mail.id
  region        = var.region
  ip_cidr_range = "10.42.0.0/26"
}

resource "google_compute_address" "mail" {
  name       = var.name
  region     = var.region
  depends_on = [google_project_service.compute]
}

resource "google_compute_firewall" "open" {
  name          = "${var.name}-open"
  network       = google_compute_network.mail.id
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = [for p in values(local.open_ports) : tostring(p)]
  }
}

resource "google_compute_firewall" "repairs" {
  name          = "${var.name}-repairs"
  network       = google_compute_network.mail.id
  source_ranges = var.ssh_from
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

data "google_compute_zones" "here" {
  region     = var.region
  depends_on = [google_project_service.compute]
}

resource "google_compute_instance" "mail" {
  name         = var.name
  machine_type = var.size
  zone         = data.google_compute_zones.here.names[0]
  boot_disk {
    auto_delete = false
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 20
    }
  }
  network_interface {
    subnetwork = google_compute_subnetwork.mail.id
    access_config {
      nat_ip                 = google_compute_address.mail.address
      public_ptr_domain_name = var.reverse ? "${var.host}." : null
    }
  }
  metadata = {
    user-data              = var.user_data
    enable-oslogin         = "FALSE"
    block-project-ssh-keys = "TRUE"
  }
  shielded_instance_config {
    enable_secure_boot = true
  }
  # No service account: the server has no rights in your project.
  lifecycle {
    prevent_destroy = true # your mail is on its disk
    ignore_changes  = [metadata["user-data"], boot_disk[0].initialize_params, zone]
  }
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
