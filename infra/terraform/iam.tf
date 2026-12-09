# More IaC test cases for Checkov. Deliberately insecure. Never apply it.

resource "aws_iam_policy" "admin_everything" {
  name = "admin-everything"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_user" "ci" {
  name = "ci-deployer"
}

resource "aws_iam_user_policy_attachment" "ci_admin" {
  user       = aws_iam_user.ci.name
  policy_arn = aws_iam_policy.admin_everything.arn
}

resource "aws_kms_key" "backups" {
  description         = "backup encryption key"
  enable_key_rotation = false
}

resource "aws_cloudtrail" "audit" {
  name                       = "audit"
  s3_bucket_name             = "acme-audit-logs"
  enable_log_file_validation = false
  is_multi_region_trail      = false
}

resource "aws_security_group" "all_open" {
  name = "all-open"

  ingress {
    from_port   = 0
    to_port     = 65535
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

resource "aws_eks_cluster" "main" {
  name     = "acme"
  role_arn = "arn:aws:iam::123456789012:role/eks"

  vpc_config {
    subnet_ids             = ["subnet-0123456789abcdef0"]
    endpoint_public_access = true
    public_access_cidrs    = ["0.0.0.0/0"]
  }
}

resource "aws_lambda_function" "thumbs" {
  function_name = "thumbs"
  role          = "arn:aws:iam::123456789012:role/lambda"
  handler       = "index.handler"
  runtime       = "nodejs14.x"
  filename      = "thumbs.zip"

  environment {
    variables = {
      DB_URL = "postgres://admin:Pg-Adm1n-Backup-2026@db.acme-corp.internal:5432/app" # expect: GAP (Postgres URL: no rule of the 7)
    }
  }
}
