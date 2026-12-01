terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Fetch the latest Ubuntu 24.04 LTS (Noble Numbat) AMI in ap-southeast-2
data "aws_ami" "ubuntu_24_04" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

# Security Group allowing SSH (22), HTTP (80), Nagios NRPE (5666), and internal ICMP for Nagios ping checks
resource "aws_security_group" "aegisops_sg" {
  name        = "aegisops-int333-sg"
  description = "AegisOps INT333 Security Group allowing SSH, HTTP, and Nagios NRPE"

  ingress {
    description = "SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTP web traffic"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Nagios NRPE"
    from_port   = 5666
    to_port     = 5666
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "Docker microservice API"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "ICMP between AegisOps nodes for Nagios check_ping"
    from_port   = -1
    to_port     = -1
    protocol    = "icmp"
    self        = true
  }

  egress {
    description = "Allow all outbound traffic"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name    = "aegisops-int333-sg"
    Project = "AegisOps"
    Course  = "INT333"
  }
}

# Launch Monitoring Node (Nagios Server)
resource "aws_instance" "monitor_node" {
  ami                         = data.aws_ami.ubuntu_24_04.id
  instance_type               = var.instance_type
  key_name                    = var.key_name
  vpc_security_group_ids      = [aws_security_group.aegisops_sg.id]
  associate_public_ip_address = true

  tags = {
    Name    = "AegisOps-Monitor-Node"
    Role    = "monitoring"
    Project = "AegisOps"
    Course  = "INT333"
  }
}

# Launch Web Node (Nginx + Puppet + NRPE)
resource "aws_instance" "web_node" {
  ami                         = data.aws_ami.ubuntu_24_04.id
  instance_type               = var.instance_type
  key_name                    = var.key_name
  vpc_security_group_ids      = [aws_security_group.aegisops_sg.id]
  associate_public_ip_address = true

  depends_on = [aws_instance.monitor_node]

  tags = {
    Name    = "AegisOps-Web-Node"
    Role    = "webserver"
    Project = "AegisOps"
    Course  = "INT333"
  }
}

# Render dynamic Ansible inventory from Terraform outputs
resource "local_file" "ansible_inventory" {
  content = templatefile("${path.module}/inventory.tpl", {
    monitor_public_ip  = aws_instance.monitor_node.public_ip
    monitor_private_ip = aws_instance.monitor_node.private_ip
    web_public_ip      = aws_instance.web_node.public_ip
    web_private_ip     = aws_instance.web_node.private_ip
  })
  filename        = "${path.module}/../ansible/inventory.ini"
  file_permission = "0644"

  depends_on = [
    aws_instance.monitor_node,
    aws_instance.web_node
  ]
}
