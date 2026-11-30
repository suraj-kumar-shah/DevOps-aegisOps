variable "aws_region" {
  description = "AWS region to deploy AegisOps infrastructure"
  type        = string
  default     = "ap-southeast-2"
}

variable "instance_type" {
  description = "EC2 instance type for AegisOps nodes"
  type        = string
  default     = "t3.micro"
}

variable "key_name" {
  description = "Existing AWS EC2 key pair name for SSH access"
  type        = string
  default     = "int333-key"
}
