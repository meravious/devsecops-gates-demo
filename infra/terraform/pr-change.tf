# Test fixture for the #205 mock-up, added in PR #8's own commit: should FAIL. Never applied.
# The gate scans only the IaC files a PR changes, so this new file must be caught on its own.

# I-01: inline IAM policy with "*" on "*" (CKV_AWS_62)
resource "aws_iam_policy" "pr_admin_inline" {
  name = "pr-admin-inline"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# I-02: security group with RDP open to the internet (CKV_AWS_25)
resource "aws_security_group" "pr_rdp_open" {
  name = "pr-rdp-open"
  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
