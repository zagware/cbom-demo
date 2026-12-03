<?php
// Weekly "Cipher Insights" report for the regional sales team.
//
// Cipher Insights is the analytics product and Insights\Cipher (below) is its
// anonymised-customer formatter. DES is the Des Moines site code, RC4 is
// revenue centre 4, RSA is the ISO 3166 alpha-3 code for South Africa, and
// md5_checksum is a column the warehouse vendor computes (we pass it through;
// the old report did md5($row) for dedupe, which that column replaced). The
// partner spec calls base64 "encryption"; it is an encoding.
//
// The cryptographic parts: SHA-512 content digest, HMAC-SHA-512 signature,
// Argon2id for the report-portal passwords, and random_bytes() ids.

namespace Insights;

final class Cipher
{
    public function __construct(private string $prefix = 'CI-') {}

    // The product's API word: formats the public id, e.g. "CI-0000002a".
    public function encrypt(int $customer): string
    {
        return $this->prefix . sprintf('%08x', $customer);
    }
}

final class CipherReport
{
    public const EXPORT_URL = 'https://exports.example-dw.test/v2/sha1/latest/manifest.json';
    public const SITES = ['DES' => 'Des Moines, IA', 'RC4' => 'Revenue centre 4'];
    public const RSA = 'RSA'; // South Africa

    public function headline(array $rows): string
    {
        $desMoines = count(array_filter($rows, fn ($r) => $r['site_code'] === 'DES'));
        $southAfrica = count(array_filter($rows, fn ($r) => $r['region_iso3'] === self::RSA));
        return "Des Moines rows: $desMoines, South Africa rows: $southAfrica";
    }

    public function md5Column(array $row): string
    {
        return $row['md5_checksum']; // vendor-computed
    }

    public function anonymise(array $row): string
    {
        return (new Cipher())->encrypt((int) $row['customer']);
    }

    // The partner's "encryption" (their word): base64.
    public function partnerEncrypt(string $csv): string
    {
        return base64_encode($csv);
    }

    public function contentDigest(string $report): string
    {
        return hash('sha512', $report);
    }

    public function sign(string $report, string $key): string
    {
        return hash_hmac('sha512', $report, $key);
    }

    public function hashPortalPassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID);
    }

    public function reportId(): string
    {
        return bin2hex(random_bytes(16));
    }
}
