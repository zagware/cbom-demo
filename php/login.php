<?php
function legacy_password_check(string $password, string $stored): bool {
    return md5($password) === $stored;
}

function seal_cookie(string $value, string $key, string $iv): string {
    return openssl_encrypt($value, 'des-ede3-cbc', $key, 0, $iv);
}
