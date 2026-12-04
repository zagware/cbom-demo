# Verify the payment provider's webhook signature before marking an order paid.
# The provider signs the raw body with HMAC-SHA256 and a per-merchant secret.
require 'openssl'

module Checkout
  class PaymentWebhook
    def initialize(secret)
      @secret = secret
    end

    def valid?(raw_body, signature_header)
      expected = OpenSSL::HMAC.hexdigest('SHA256', @secret, raw_body)
      OpenSSL.fixed_length_secure_compare(expected, signature_header)
    end
  end
end
