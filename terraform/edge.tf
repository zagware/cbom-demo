resource "aws_lb_listener" "public_https" {
  load_balancer_arn = aws_lb.edge.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = aws_acm_certificate.edge.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_kms_key" "release_signing" {
  description              = "Release artefact signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_3072"
}
