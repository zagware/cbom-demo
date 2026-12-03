<?php
// Support-desk impersonation links: an agent opens a customer's account view
// from the ticket. The ticket system and the storefront run in the same
// cluster, so the original author decided the token did not need a signature
// ("it never leaves the VPC"). It does: the link is pasted into tickets and chat.

use Lcobucci\JWT\Configuration;

function impersonation_link(string $agentId, string $customerId): string
{
    $config = Configuration::forUnsecuredSigner();
    $now = new DateTimeImmutable();
    $token = $config->builder()
        ->issuedBy('https://support.demo.zagware.test')
        ->relatedTo($customerId)
        ->withClaim('agent', $agentId)
        ->expiresAt($now->modify('+15 minutes'))
        ->getToken($config->signer(), $config->signingKey());

    return 'https://shop.demo.zagware.test/account?impersonate=' . $token->toString();
}
