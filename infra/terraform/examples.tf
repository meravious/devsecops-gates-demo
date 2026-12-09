# Terraform secret test cases. Deliberately insecure. Never apply it.
# Markers: "expect: TP" = a real secret the report must list, "expect: FP" = not a real secret.
# All values are fake. See SECRET_CASES.md.

# False positives: the key pair published in the AWS documentation
provider "aws" {
  alias      = "docs_example"
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"                     # expect: FP (AWS documentation example)
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" # expect: FP (AWS documentation example)
}

resource "aws_key_pair" "deploy" {
  key_name   = "deploy"
  public_key = file("${path.module}/../keys/deploy_key.pub") # expect: FP (public key, not a secret)
}

# The private key committed in infra/keys/deploy_key.pem (a true positive) is used here
resource "aws_instance" "bastion" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"
  key_name      = aws_key_pair.deploy.key_name

  connection {
    type        = "ssh"
    user        = "ec2-user"
    host        = self.public_ip
    private_key = file("${path.module}/../keys/deploy_key.pem")
  }
}
