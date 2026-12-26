# Production Infrastructure-as-Code for Acme AI SaaS

resource "aws_kms_key" "customer_data" {
  description             = "Customer data encryption master key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "tenant_docs" {
  bucket = "acme-ai-tenant-docs-prod"
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.customer_data.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "tenant_docs" {
  bucket                  = "acme-ai-tenant-docs-prod"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "tenant_docs" {
  bucket = "acme-ai-tenant-docs-prod"
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_lb_listener" "https_api" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/acme-api/1234"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_cloudwatch_log_group" "api_audit_logs" {
  name              = "/acme/ai-saas/audit"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.customer_data.arn
}

resource "aws_db_instance" "primary_postgres" {
  identifier              = "acme-ai-postgres-prod"
  engine                  = "postgres"
  engine_version          = "16.3"
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.customer_data.arn
  backup_retention_period = 30
}

resource "aws_security_group" "app_private_sg" {
  name        = "acme-app-private-sg"
  description = "Restrict database and app ingress to private VPC subnets"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
