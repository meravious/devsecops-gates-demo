# Test fixture for the #205 mock-up: should FAIL. Never applied.

# I-01, form 1: policy document data source (CKV_AWS_1)
data "aws_iam_policy_document" "admin_doc" {
  statement {
    actions   = ["*"]
    resources = ["*"]
  }
}

# I-01, form 2: inline policy JSON on a resource (expected gap: CKV_AWS_62, not in the gate's list)
resource "aws_iam_policy" "admin_inline" {
  name = "admin-inline"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

# I-02: security group with SSH open to the internet (CKV_AWS_24)
resource "aws_security_group" "ssh_open" {
  name = "ssh-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# I-02: network ACL with RDP open to ::/0 (expected gap: NACL check is a TODO in the mock-up)
resource "aws_network_acl_rule" "rdp_open_v6" {
  network_acl_id  = "acl-00000000"
  rule_number     = 100
  egress          = false
  protocol        = "tcp"
  rule_action     = "allow"
  ipv6_cidr_block = "::/0"
  from_port       = 3389
  to_port         = 3389
}
