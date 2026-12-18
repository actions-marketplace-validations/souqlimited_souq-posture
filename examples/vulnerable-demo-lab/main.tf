resource "aws_s3_bucket" "demo" {
  bucket = "souq-demo-public-bucket"
  acl    = "public-read"
}

resource "aws_db_instance" "demo" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_security_group" "demo" {
  name = "demo-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
