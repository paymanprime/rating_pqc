# Email from the EU stack: SES in eu-central-1, sending as eu.<domain> with
# DKIM signing as that name (strictly aligned under the domain's DMARC
# policy), its own MAIL FROM domain, and the same two configuration sets as
# the US. SES starts in its sandbox in a new region: production access is a
# manual step (docs/stage5/manual-steps.md).

resource "aws_sesv2_configuration_set" "reports" {
  configuration_set_name = "reports"

  delivery_options {
    tls_policy = "REQUIRE"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }

  suppression_options {
    suppressed_reasons = ["BOUNCE", "COMPLAINT"]
  }
}

resource "aws_sesv2_configuration_set" "campaigns" {
  configuration_set_name = "campaigns"

  delivery_options {
    tls_policy = "REQUIRE"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }

  sending_options {
    sending_enabled = true
  }
}

resource "aws_sesv2_account_suppression_attributes" "this" {
  suppressed_reasons = ["BOUNCE", "COMPLAINT"]
}

resource "aws_sesv2_configuration_set_event_destination" "this" {
  for_each               = { reports = aws_sesv2_configuration_set.reports.configuration_set_name, campaigns = aws_sesv2_configuration_set.campaigns.configuration_set_name }
  configuration_set_name = each.value
  event_destination_name = "to-queue"

  event_destination {
    enabled              = true
    matching_event_types = each.key == "reports" ? ["SEND", "DELIVERY", "BOUNCE", "COMPLAINT", "REJECT", "DELIVERY_DELAY"] : ["BOUNCE", "COMPLAINT", "REJECT"]

    sns_destination {
      topic_arn = aws_sns_topic.ses_events.arn
    }
  }
}

resource "aws_sesv2_email_identity" "site" {
  email_identity         = local.site
  configuration_set_name = aws_sesv2_configuration_set.reports.configuration_set_name

  dkim_signing_attributes {
    next_signing_key_length = "RSA_2048_BIT"
  }
}

resource "aws_route53_record" "dkim" {
  count   = 3
  zone_id = data.aws_route53_zone.product.zone_id
  name    = "${aws_sesv2_email_identity.site.dkim_signing_attributes[0].tokens[count.index]}._domainkey.${local.site}"
  type    = "CNAME"
  ttl     = 1800
  records = ["${aws_sesv2_email_identity.site.dkim_signing_attributes[0].tokens[count.index]}.dkim.amazonses.com"]
}

resource "aws_sesv2_email_identity_mail_from_attributes" "site" {
  email_identity         = aws_sesv2_email_identity.site.email_identity
  mail_from_domain       = "bounce.${local.site}"
  behavior_on_mx_failure = "USE_DEFAULT_VALUE"
}

resource "aws_route53_record" "mail_from_mx" {
  zone_id = data.aws_route53_zone.product.zone_id
  name    = "bounce.${local.site}"
  type    = "MX"
  ttl     = 3600
  records = ["10 feedback-smtp.${local.region}.amazonses.com"]
}

resource "aws_route53_record" "mail_from_spf" {
  zone_id = data.aws_route53_zone.product.zone_id
  name    = "bounce.${local.site}"
  type    = "TXT"
  ttl     = 3600
  records = ["v=spf1 include:amazonses.com -all"]
}
