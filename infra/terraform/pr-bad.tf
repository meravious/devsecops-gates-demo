# Test fixture for the #205 mock-up, added in PR #8's own commit: should FAIL. Never applied.
# Copied from test PR #1 (infra/terraform/bad.tf), so the scan of this PR's changes sees it.

# I-01, form 1: policy document data source (CKV_AWS_1)
data "aws_iam_policy_document" "pr_admin_doc" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

# I-01, form 2: inline policy JSON on a resource (CKV_AWS_62)
resource "aws_iam_policy" "pr_admin_inline_copy" {
  name = "pr-admin-inline-copy"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# I-02: security group with SSH open to the internet (CKV_AWS_24)
resource "aws_security_group" "pr_ssh_open" {
  name = "pr-ssh-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# I-02: network ACL with RDP open to ::/0 (expected gap: no NACL check in the mock-up)
resource "aws_network_acl_rule" "pr_rdp_open_v6" {
  network_acl_id  = "acl-00000000"
  rule_number     = 100
  egress          = false
  protocol        = "tcp"
  rule_action     = "allow"
  ipv6_cidr_block = "::/0"
  from_port       = 3389
  to_port         = 3389
}
