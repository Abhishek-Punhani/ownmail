terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.30"
    }
  }
}

# Logins come from the environment, so they are in no file: CLOUDFLARE_API_TOKEN and
# AWS_ACCESS_KEY_ID
# with AWS_SECRET_ACCESS_KEY, or AWS_PROFILE.
provider "aws" {
  region = var.region
  default_tags {
    tags = { Name = var.name }
  }
}
provider "cloudflare" {}

locals {
  address = aws_eip.mail.public_ip
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

# A network of its own: not every account has the default one.
resource "aws_vpc" "mail" {
  cidr_block = "10.42.0.0/24"
}

resource "aws_internet_gateway" "mail" {
  vpc_id = aws_vpc.mail.id
}

resource "aws_subnet" "mail" {
  vpc_id     = aws_vpc.mail.id
  cidr_block = "10.42.0.0/26"
}

resource "aws_route_table" "mail" {
  vpc_id = aws_vpc.mail.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.mail.id
  }
}

resource "aws_route_table_association" "mail" {
  subnet_id      = aws_subnet.mail.id
  route_table_id = aws_route_table.mail.id
}

resource "aws_security_group" "mail" {
  name        = var.name
  description = "Mail server"
  vpc_id      = aws_vpc.mail.id
}

resource "aws_vpc_security_group_ingress_rule" "open" {
  for_each          = local.open_ports
  security_group_id = aws_security_group.mail.id
  description       = each.key
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "repairs" {
  for_each          = toset(var.ssh_from)
  security_group_id = aws_security_group.mail.id
  description       = "repairs"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = each.value
}

resource "aws_vpc_security_group_egress_rule" "out" {
  security_group_id = aws_security_group.mail.id
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_key_pair" "mail" {
  key_name   = var.name
  public_key = var.ssh_public_key
}

resource "aws_instance" "mail" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = var.size
  subnet_id              = aws_subnet.mail.id
  vpc_security_group_ids = [aws_security_group.mail.id]
  key_name               = aws_key_pair.mail.key_name
  user_data              = var.user_data
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  root_block_device {
    volume_size           = 20
    volume_type           = "gp3"
    encrypted             = true
    delete_on_termination = false
  }
  lifecycle {
    prevent_destroy = true # your mail is on its disk
    ignore_changes  = [user_data, ami]
  }
}

resource "aws_eip" "mail" {
  domain     = "vpc"
  depends_on = [aws_internet_gateway.mail]
}

resource "aws_eip_association" "mail" {
  allocation_id = aws_eip.mail.id
  instance_id   = aws_instance.mail.id
}

resource "aws_eip_domain_name" "mail" {
  count         = var.reverse ? 1 : 0
  allocation_id = aws_eip.mail.allocation_id
  domain_name   = var.host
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
