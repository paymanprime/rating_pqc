# The product domain, its delegation of the scanner zone, and email: SES with
# DKIM signing as the domain itself, a custom MAIL FROM domain, DMARC and
# TLS reporting, and every send event captured on a queue.

resource "aws_route53_zone" "product" {
  name = local.domain
}

resource "aws_route53_record" "scan_delegation" {
  count   = local.production && length(local.cfg.scan_zone_name_servers) > 0 ? 1 : 0
  zone_id = aws_route53_zone.product.zone_id
  name    = local.cfg.scanner_zone
  type    = "NS"
  ttl     = 172800
  records = local.cfg.scan_zone_name_servers
}

resource "aws_route53_record" "mx" {
  zone_id = aws_route53_zone.product.zone_id
  name    = local.domain
  type    = "MX"
  ttl     = 3600
  records = local.cfg.contacts.mail_provider_mx
}

resource "aws_route53_record" "spf" {
  zone_id = aws_route53_zone.product.zone_id
  name    = local.domain
  type    = "TXT"
  ttl     = 3600
  records = ["v=spf1 ${local.cfg.contacts.mail_provider_spf} -all"]
}

resource "aws_route53_record" "dmarc" {
  zone_id = aws_route53_zone.product.zone_id
  name    = "_dmarc.${local.domain}"
  type    = "TXT"
  ttl     = 3600
  records = ["v=DMARC1; p=quarantine; adkim=s; aspf=r; rua=mailto:${local.cfg.contacts.dmarc}"]
}

resource "aws_route53_record" "tlsrpt" {
  zone_id = aws_route53_zone.product.zone_id
  name    = "_smtp._tls.${local.domain}"
  type    = "TXT"
  ttl     = 3600
  records = ["v=TLSRPTv1; rua=mailto:${local.cfg.contacts.dmarc}"]
}

resource "aws_sesv2_configuration_set" "reports" {
  configuration_set_name = "reports"

  reputation_options {
    reputation_metrics_enabled = true
  }

  suppression_options {
    suppressed_reasons = ["BOUNCE", "COMPLAINT"]
  }
}

resource "aws_sesv2_account_suppression_attributes" "this" {
  suppressed_reasons = ["BOUNCE", "COMPLAINT"]
}

resource "aws_sesv2_email_identity" "domain" {
  email_identity         = local.domain
  configuration_set_name = aws_sesv2_configuration_set.reports.configuration_set_name

  dkim_signing_attributes {
    next_signing_key_length = "RSA_2048_BIT"
  }
}

resource "aws_route53_record" "dkim" {
  count   = 3
  zone_id = aws_route53_zone.product.zone_id
  name    = "${aws_sesv2_email_identity.domain.dkim_signing_attributes[0].tokens[count.index]}._domainkey.${local.domain}"
  type    = "CNAME"
  ttl     = 1800
  records = ["${aws_sesv2_email_identity.domain.dkim_signing_attributes[0].tokens[count.index]}.dkim.amazonses.com"]
}

resource "aws_sesv2_email_identity_mail_from_attributes" "domain" {
  email_identity         = aws_sesv2_email_identity.domain.email_identity
  mail_from_domain       = "bounce.${local.domain}"
  behavior_on_mx_failure = "USE_DEFAULT_VALUE"
}

resource "aws_route53_record" "mail_from_mx" {
  zone_id = aws_route53_zone.product.zone_id
  name    = "bounce.${local.domain}"
  type    = "MX"
  ttl     = 3600
  records = ["10 feedback-smtp.${local.primary}.amazonses.com"]
}

resource "aws_route53_record" "mail_from_spf" {
  zone_id = aws_route53_zone.product.zone_id
  name    = "bounce.${local.domain}"
  type    = "TXT"
  ttl     = 3600
  records = ["v=spf1 include:amazonses.com -all"]
}

resource "aws_sns_topic" "ses_events" {
  name              = "ses-events"
  kms_master_key_id = aws_kms_key.app_data.arn
}

resource "aws_sesv2_configuration_set_event_destination" "events" {
  configuration_set_name = aws_sesv2_configuration_set.reports.configuration_set_name
  event_destination_name = "to-queue"

  event_destination {
    enabled              = true
    matching_event_types = ["SEND", "DELIVERY", "BOUNCE", "COMPLAINT", "REJECT", "DELIVERY_DELAY"]

    sns_destination {
      topic_arn = aws_sns_topic.ses_events.arn
    }
  }
}

resource "aws_sns_topic_subscription" "ses_events" {
  topic_arn            = aws_sns_topic.ses_events.arn
  protocol             = "sqs"
  endpoint             = aws_sqs_queue.this["ses-events"].arn
  raw_message_delivery = true
}

# Stage 3: production delegates staging.<domain> to the staging account's zone
# once its name servers are in config.json (staging_zone_name_servers).
resource "aws_route53_record" "staging_delegation" {
  count   = local.production && length(lookup(local.cfg, "staging_zone_name_servers", [])) > 0 ? 1 : 0
  zone_id = aws_route53_zone.product.zone_id
  name    = "staging.${local.cfg.domain}"
  type    = "NS"
  ttl     = 172800
  records = lookup(local.cfg, "staging_zone_name_servers", [])
}

output "product_zone_name_servers" {
  description = "Set these at the registrar for the product domain."
  value       = aws_route53_zone.product.name_servers
}
