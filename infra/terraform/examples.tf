# Terraform secret test cases. Deliberately insecure. Never apply it.
# Markers (see SECRET_CASES.md): "expect: TP <rule>" = a real secret that Gitleaks rule must catch,
# "expect: FP <rule>" = looks like that rule's target but is not a secret, "expect: GAP" = a real secret
# none of the 7 Gitleaks rules catches. All values are fake.

# False positives: the key pair published in the AWS documentation
provider "aws" {
  alias      = "docs_example"
  region     = "us-east-1"
  access_key = "AKIAIOSFODNN7EXAMPLE"                     # expect: FP aws-access-token (AWS documentation example)
  secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" # expect: FP generic-api-key (AWS documentation example)
}

resource "aws_key_pair" "deploy" {
  key_name   = "deploy"
  public_key = file("${path.module}/../keys/deploy_key.pub") # expect: FP generic-api-key (public key, not a secret)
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
