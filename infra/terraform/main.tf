# Deliberately insecure Terraform. For scanner testing only. Never apply it.
# Checkov should fail most checks below. No backend, no state: it is never initialised.

provider "aws" {
  region = "us-east-1"
  # Hard-coded credentials (fake values): Checkov CKV_AWS_41, Gitleaks aws-access-token
  access_key = "AKIAQ3EGRWZB7NKYF4XD" # expect: TP aws-access-token
  secret_key = "wJ8rT2xLq9VnB4mZk7Ps1Hy6Dc3Fg5Ja0eXuQwRt" # expect: TP generic-api-key
}

# Public, unencrypted, unversioned, unlogged bucket
resource "aws_s3_bucket" "data" {
  bucket = "devsecops-gates-demo-public-data"
}

resource "aws_s3_bucket_acl" "data" {
  bucket = aws_s3_bucket.data.id
  acl    = "public-read-write"
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket                  = aws_s3_bucket.data.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# SSH and RDP open to the internet, all egress
resource "aws_security_group" "open" {
  name        = "open-to-world"
  description = "Demo group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Public, unencrypted database with a password in code
resource "aws_db_instance" "db" {
  identifier          = "demo-db"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  password            = "Pr0d-Db-P@ssw0rd-2026!" # expect: GAP (special characters)
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
  backup_retention_period = 0
}

# Unencrypted disk
resource "aws_ebs_volume" "disk" {
  availability_zone = "us-east-1a"
  size              = 10
  encrypted         = false
}

# Instance with a public IP and IMDSv1 allowed
resource "aws_instance" "web" {
  ami                         = "ami-0123456789abcdef0"
  instance_type               = "t3.micro"
  associate_public_ip_address = true
  vpc_security_group_ids      = [aws_security_group.open.id]

  metadata_options {
    http_tokens = "optional"
  }

  user_data = <<-EOF
    #!/bin/bash
    export DB_PASSWORD="Pr0d-Db-P@ssw0rd-2026!" # expect: GAP (special characters)
  EOF
}
