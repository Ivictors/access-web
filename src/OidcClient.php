<?php
declare(strict_types=1);

final class OidcClient
{
    private string $publicBase;
    private string $internalBase;
    private string $clientId;
    private string $clientSecret;
    private string $redirectUri;
    private string $postLogoutRedirectUri;

    public function __construct()
    {
        $this->publicBase = rtrim(getenv('ACCESS_OIDC_PUBLIC_BASE_URL') ?: '', '/');
        $this->internalBase = rtrim(getenv('ACCESS_OIDC_INTERNAL_BASE_URL') ?: '', '/');
        $this->clientId = getenv('ACCESS_OIDC_CLIENT_ID') ?: '';
        $this->clientSecret = getenv('ACCESS_OIDC_CLIENT_SECRET') ?: '';
        $this->redirectUri = getenv('ACCESS_OIDC_REDIRECT_URI') ?: '';
        $this->postLogoutRedirectUri = getenv('ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI') ?: '';
        if ($this->clientId === '' || $this->clientSecret === '' ||
            $this->redirectUri === '' || !$this->validOrigin($this->publicBase) ||
            !$this->validOrigin($this->internalBase) ||
            !$this->validPostLogoutRedirectUri()) {
            throw new RuntimeException('Configuração OIDC indisponível.');
        }
    }

    private function validPostLogoutRedirectUri(): bool
    {
        $redirect = parse_url($this->redirectUri);
        $logout = parse_url($this->postLogoutRedirectUri);
        return is_array($redirect) && is_array($logout) &&
            in_array($logout['scheme'] ?? '', ['http', 'https'], true) &&
            ($logout['scheme'] ?? null) === ($redirect['scheme'] ?? null) &&
            ($logout['host'] ?? null) === ($redirect['host'] ?? null) &&
            ($logout['port'] ?? null) === ($redirect['port'] ?? null) &&
            isset($logout['path']) && str_starts_with($logout['path'], '/') &&
            !isset($logout['user']) && !isset($logout['pass']) &&
            !isset($logout['query']) && !isset($logout['fragment']) &&
            preg_match('/[\x00-\x1F\x7F]/', $this->postLogoutRedirectUri) !== 1;
    }

    private function validOrigin(string $value): bool
    {
        $parts = parse_url($value);
        return is_array($parts) && in_array($parts['scheme'] ?? '', ['http', 'https'], true) &&
            !empty($parts['host']) && !isset($parts['user']) && !isset($parts['pass']) &&
            preg_match('#^/realms/[A-Za-z0-9_-]+$#D', $parts['path'] ?? '') === 1 &&
            !isset($parts['query']) && !isset($parts['fragment']);
    }

    public function authorizationUrl(string $state, string $nonce, string $verifier): string
    {
        return $this->publicBase . '/protocol/openid-connect/auth?' . http_build_query([
            'response_type' => 'code', 'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri, 'scope' => 'openid',
            'state' => $state, 'nonce' => $nonce,
            'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
            'code_challenge_method' => 'S256',
        ]);
    }

    public function complete(string $code, string $nonce, string $verifier): void
    {
        $tokens = $this->tokenRequest([
            'grant_type' => 'authorization_code', 'code' => $code,
            'redirect_uri' => $this->redirectUri, 'code_verifier' => $verifier,
        ]);
        $idToken = $tokens['id_token'] ?? '';
        $claims = $this->verifiedClaims(is_string($idToken) ? $idToken : '');
        $audience = $claims['aud'] ?? null;
        $audiences = is_string($audience) ? [$audience] : $audience;
        $now = time();
        if (!is_array($claims) || !is_string($claims['nonce'] ?? null) ||
            !hash_equals($nonce, $claims['nonce']) ||
            ($claims['iss'] ?? '') !== $this->publicBase ||
            !is_array($audiences) || !array_is_list($audiences) ||
            count($audiences) === 0 || count(array_filter($audiences, 'is_string')) !== count($audiences) ||
            !in_array($this->clientId, $audiences, true) ||
            (count($audiences) > 1 && ($claims['azp'] ?? null) !== $this->clientId) ||
            (isset($claims['azp']) && $claims['azp'] !== $this->clientId) ||
            !is_int($claims['exp'] ?? null) || $claims['exp'] <= $now ||
            !is_int($claims['iat'] ?? null) || $claims['iat'] > $now + 60 ||
            (array_key_exists('nbf', $claims) && (!is_int($claims['nbf']) || $claims['nbf'] > $now + 60)) ||
            !is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new RuntimeException('Resposta OIDC inválida.');
        }
        $this->validateTokens($tokens);
        $userinfo = $this->request($this->internalBase . '/protocol/openid-connect/userinfo',
            [], (string) ($tokens['access_token'] ?? ''));
        if (($userinfo['sub'] ?? '') !== $claims['sub']) {
            throw new RuntimeException('Identidade OIDC inválida.');
        }
        $this->saveTokens($tokens);
        $_SESSION['oidc_id_token'] = $idToken;
        $_SESSION['oidc_subject'] = $claims['sub'];
    }

    public function logoutUrl(string $idToken): string
    {
        return $this->publicBase . '/protocol/openid-connect/logout?' . http_build_query([
            'id_token_hint' => $idToken,
            'client_id' => $this->clientId,
            'post_logout_redirect_uri' => $this->postLogoutRedirectUri,
        ]);
    }

    public function isTrustedLogoutUrl(string $url): bool
    {
        if (preg_match('/[\x00-\x1F\x7F]/', $url) === 1) {
            return false;
        }
        $expected = parse_url($this->publicBase);
        $actual = parse_url($url);
        return is_array($expected) && is_array($actual) &&
            ($actual['scheme'] ?? null) === ($expected['scheme'] ?? null) &&
            ($actual['host'] ?? null) === ($expected['host'] ?? null) &&
            ($actual['port'] ?? null) === ($expected['port'] ?? null) &&
            ($actual['path'] ?? null) === ($expected['path'] . '/protocol/openid-connect/logout') &&
            !isset($actual['user']) && !isset($actual['pass']) &&
            !isset($actual['fragment']) && isset($actual['query']);
    }

    private function verifiedClaims(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) {
            return null;
        }
        $headerJson = $this->decodeBase64Url($parts[0]);
        $claimsJson = $this->decodeBase64Url($parts[1]);
        if ($headerJson === null || $claimsJson === null) {
            return null;
        }
        $header = json_decode($headerJson, true);
        $claims = json_decode($claimsJson, true);
        if (!is_array($header) || !is_array($claims) || ($header['alg'] ?? '') !== 'RS256' ||
            !is_string($header['kid'] ?? null)) {
            return null;
        }
        $keys = $this->signingKeys($header['kid']);
        foreach ($keys['keys'] ?? [] as $key) {
            if (($key['kid'] ?? null) !== $header['kid'] || ($key['kty'] ?? null) !== 'RSA' ||
                ($key['use'] ?? 'sig') !== 'sig' || !is_string($key['x5c'][0] ?? null)) {
                continue;
            }
            $pem = "-----BEGIN CERTIFICATE-----\n" . chunk_split($key['x5c'][0], 64, "\n") . "-----END CERTIFICATE-----\n";
            $signature = $this->decodeBase64Url($parts[2]);
            if ($signature !== null && openssl_verify($parts[0] . '.' . $parts[1], $signature, $pem, OPENSSL_ALGO_SHA256) === 1) {
                return $claims;
            }
        }
        return null;
    }

    private function decodeBase64Url(string $segment): ?string
    {
        if ($segment === '' || preg_match('/^[A-Za-z0-9_-]+$/D', $segment) !== 1 || strlen($segment) % 4 === 1) {
            return null;
        }
        $decoded = base64_decode(strtr($segment, '-_', '+/') . str_repeat('=', (4 - strlen($segment) % 4) % 4), true);
        return $decoded === false ? null : $decoded;
    }

    private function signingKeys(string $kid): array
    {
        $directory = sys_get_temp_dir() . '/access-web-oidc-jwks';
        if (!is_dir($directory) && !mkdir($directory, 0700) && !is_dir($directory)) {
            throw new RuntimeException('Cache OIDC indisponível.');
        }
        $permissions = fileperms($directory);
        if (is_link($directory) || $permissions === false || ($permissions & 0077) !== 0) {
            throw new RuntimeException('Cache OIDC indisponível.');
        }
        $path = $directory . '/' . hash('sha256', $this->internalBase) . '.json';
        if (is_link($path)) {
            throw new RuntimeException('Cache OIDC indisponível.');
        }
        $handle = fopen($path, 'c+');
        if ($handle === false) {
            throw new RuntimeException('Cache OIDC indisponível.');
        }
        try {
            if (!flock($handle, LOCK_EX)) {
                throw new RuntimeException('Cache OIDC indisponível.');
            }
            $cached = json_decode((string) stream_get_contents($handle, 1048576), true);
            if (is_array($cached) && is_int($cached['expires_at'] ?? null) && $cached['expires_at'] > time() &&
                $this->containsKid($cached['keys'] ?? null, $kid)) {
                return ['keys' => $cached['keys']];
            }
            $keys = $this->request($this->internalBase . '/protocol/openid-connect/certs', [], '', false);
            if (!is_array($keys['keys'] ?? null)) {
                throw new RuntimeException('Chaves OIDC inválidas.');
            }
            $encoded = json_encode(['expires_at' => time() + 300, 'keys' => $keys['keys']]);
            if ($encoded === false || strlen($encoded) > 1048576 || !rewind($handle) ||
                !ftruncate($handle, 0) || fwrite($handle, $encoded) !== strlen($encoded) || !fflush($handle)) {
                throw new RuntimeException('Cache OIDC indisponível.');
            }
            return $keys;
        } finally {
            flock($handle, LOCK_UN);
            fclose($handle);
        }
    }

    private function containsKid(mixed $keys, string $kid): bool
    {
        if (!is_array($keys)) {
            return false;
        }
        foreach ($keys as $key) {
            if (is_array($key) && ($key['kid'] ?? null) === $kid) {
                return true;
            }
        }
        return false;
    }

    public function accessToken(): string
    {
        if (empty($_SESSION['oidc_access_token'])) {
            throw new RuntimeException('Sessão OIDC indisponível.');
        }
        if ((int) ($_SESSION['oidc_expires_at'] ?? 0) <= time() + 30) {
            $refresh = $_SESSION['oidc_refresh_token'] ?? '';
            if (!is_string($refresh) || $refresh === '') {
                throw new RuntimeException('Sessão OIDC expirada.');
            }
            $this->saveTokens($this->tokenRequest(['grant_type' => 'refresh_token', 'refresh_token' => $refresh]), true);
        }
        return (string) $_SESSION['oidc_access_token'];
    }

    private function validateTokens(array $tokens): void
    {
        if (!is_string($tokens['access_token'] ?? null) || $tokens['access_token'] === '' ||
            !is_int($tokens['expires_in'] ?? null) || $tokens['expires_in'] <= 0) {
            throw new RuntimeException('Resposta OIDC incompleta.');
        }
    }

    private function saveTokens(array $tokens, bool $preserveRefresh = false): void
    {
        $this->validateTokens($tokens);
        $_SESSION['oidc_access_token'] = $tokens['access_token'];
        if (is_string($tokens['refresh_token'] ?? null) && $tokens['refresh_token'] !== '') {
            $_SESSION['oidc_refresh_token'] = $tokens['refresh_token'];
        } elseif (!$preserveRefresh) {
            unset($_SESSION['oidc_refresh_token']);
        }
        $_SESSION['oidc_expires_at'] = time() + (int) $tokens['expires_in'];
    }

    private function tokenRequest(array $fields): array
    {
        return $this->request($this->internalBase . '/protocol/openid-connect/token',
            $fields + ['client_id' => $this->clientId, 'client_secret' => $this->clientSecret]);
    }

    private function request(string $url, array $fields, string $bearer = '', bool $post = true): array
    {
        $handle = curl_init($url);
        if ($handle === false) {
            throw new RuntimeException('Keycloak indisponível.');
        }
        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_HTTPHEADER => $bearer !== '' ? ['Authorization: Bearer ' . $bearer] :
                ['Content-Type: application/x-www-form-urlencoded'],
        ]);
        if ($post && $bearer === '') {
            curl_setopt($handle, CURLOPT_POST, true);
            curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($fields));
        }
        try {
            $body = curl_exec($handle);
            $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        } finally {
            curl_close($handle);
        }
        $data = is_string($body) ? json_decode($body, true) : null;
        if ($status !== 200 || !is_array($data)) {
            throw new RuntimeException('Keycloak indisponível ou resposta inválida.');
        }
        return $data;
    }
}
