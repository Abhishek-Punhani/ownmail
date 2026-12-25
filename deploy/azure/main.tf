terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 5.16"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# Logins come from the environment, so they are in no file: CLOUDFLARE_API_TOKEN and
# ARM_SUBSCRIPTION_ID, with
# the login of "az login" or ARM_TENANT_ID, ARM_CLIENT_ID and ARM_CLIENT_SECRET.
provider "azurerm" {
  features {}
}
provider "cloudflare" {}

locals {
  address = azurerm_public_ip.mail.ip_address
}

resource "azurerm_resource_group" "mail" {
  name     = var.name
  location = var.region
}

resource "azurerm_virtual_network" "mail" {
  name                = var.name
  location            = azurerm_resource_group.mail.location
  resource_group_name = azurerm_resource_group.mail.name
  address_space       = ["10.42.0.0/24"]
}

resource "azurerm_subnet" "mail" {
  name                 = var.name
  resource_group_name  = azurerm_resource_group.mail.name
  virtual_network_name = azurerm_virtual_network.mail.name
  address_prefixes     = ["10.42.0.0/26"]
}

resource "azurerm_public_ip" "mail" {
  name                = var.name
  location            = azurerm_resource_group.mail.location
  resource_group_name = azurerm_resource_group.mail.name
  allocation_method   = "Static"
  sku                 = "Standard"
  domain_name_label   = var.name
  reverse_fqdn        = var.reverse ? "${var.host}." : null
}

resource "azurerm_network_security_group" "mail" {
  name                = var.name
  location            = azurerm_resource_group.mail.location
  resource_group_name = azurerm_resource_group.mail.name
  security_rule {
    name                       = "open"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_ranges    = [for p in values(local.open_ports) : tostring(p)]
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
  security_rule {
    name                       = "repairs"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefixes    = var.ssh_from
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_interface" "mail" {
  name                = var.name
  location            = azurerm_resource_group.mail.location
  resource_group_name = azurerm_resource_group.mail.name
  ip_configuration {
    name                          = "mail"
    subnet_id                     = azurerm_subnet.mail.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.mail.id
  }
}

resource "azurerm_network_interface_security_group_association" "mail" {
  network_interface_id      = azurerm_network_interface.mail.id
  network_security_group_id = azurerm_network_security_group.mail.id
}

resource "azurerm_linux_virtual_machine" "mail" {
  name                  = var.name
  computer_name         = "mail"
  location              = azurerm_resource_group.mail.location
  resource_group_name   = azurerm_resource_group.mail.name
  size                  = var.size
  admin_username        = "keeper"
  network_interface_ids = [azurerm_network_interface.mail.id]
  custom_data           = base64encode(var.user_data)
  admin_ssh_key {
    username   = "keeper"
    public_key = var.ssh_public_key
  }
  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "StandardSSD_LRS"
    disk_size_gb         = 30
  }
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }
  lifecycle {
    prevent_destroy = true # your mail is on its disk
    ignore_changes  = [custom_data, source_image_reference, admin_ssh_key]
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
