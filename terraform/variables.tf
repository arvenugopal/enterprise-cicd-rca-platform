variable "aws_region" {
  description = "AWS region for the reference build."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Prefix applied to AWS resource names."
  type        = string
  default     = "cicd-rca-platform"
}

variable "environment" {
  description = "Logical environment identifier."
  type        = string
  default     = "reference"
}

variable "vpc_cidr" {
  description = "CIDR block for the isolated VPC."
  type        = string
  default     = "10.50.0.0/16"
}

variable "private_subnet_cidrs" {
  description = "CIDR blocks for private Fargate and interface-endpoint subnets."
  type        = list(string)
  default     = ["10.50.10.0/24", "10.50.20.0/24"]
}

variable "availability_zones" {
  description = "Pinned availability zones matching private_subnet_cidrs order."
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "container_image_tag" {
  description = "Immutable image tag for ECS Fargate."
  type        = string
  default     = "v0.1.0"
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days."
  type        = number
  default     = 365
}
