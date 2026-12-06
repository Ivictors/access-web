<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/OidcClient.php';
require_once __DIR__ . '/../src/GatewayClient.php';

function checkOidc(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function rejectsOidc(callable $action, string $message): void
{
    try {
        $action();
    } catch (RuntimeException $exception) {
        return;
    }
    throw new RuntimeException($message);
}

function base64Url(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

function signedToken(array $claims, OpenSSLAsymmetricKey $key, string $kid = 'key-1'): string
{
    $body = base64Url((string) json_encode(['alg' => 'RS256', 'kid' => $kid])) . '.' .
        base64Url((string) json_encode($claims));
    openssl_sign($body, $signature, $key, OPENSSL_ALGO_SHA256);
    return $body . '.' . base64Url($signature);
}

function writeFixture(string $path, array $fixture): void
{
    file_put_contents($path, json_encode($fixture));
}

$directory = sys_get_temp_dir() . '/access-web-oidc-test-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$fixturePath = $directory . '/fixture.json';
$certsLog = $directory . '/certs.log';
$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
checkOidc($key instanceof OpenSSLAsymmetricKey, 'Could not generate signing key');
$csr = openssl_csr_new(['commonName' => 'oidc-test'], $key);
$certificate = openssl_csr_sign($csr, null, $key, 1);
openssl_x509_export($certificate, $certificatePem);
$x5c = preg_replace('/-----[^-]+-----|\s+/', '', $certificatePem);

$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
checkOidc(is_resource($listener), 'Could not reserve provider port');
$address = stream_socket_get_name($listener, false);
fclose($listener);
$base = 'http://' . $address . '/realms/test';
putenv('ACCESS_OIDC_PUBLIC_BASE_URL=' . $base);
putenv('ACCESS_OIDC_INTERNAL_BASE_URL=' . $base);
putenv('ACCESS_OIDC_CLIENT_ID=access-web');
putenv('ACCESS_OIDC_CLIENT_SECRET=test-secret');
putenv('ACCESS_OIDC_REDIRECT_URI=http://127.0.0.1/callback');
putenv('ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI=http://127.0.0.1/');
putenv('ACCESS_WEB_OIDC_ENABLED=true');

$environment = getenv();
$environment['OIDC_TEST_FIXTURE'] = $fixturePath;
$environment['OIDC_TEST_CERTS_LOG'] = $certsLog;
$process = proc_open([PHP_BINARY, '-S', $address, __DIR__ . '/oidc_provider.php'],
    [0 => ['pipe', 'r'], 1 => ['file', $directory . '/server.log', 'w'],
        2 => ['file', $directory . '/server.err', 'w']], $pipes, null, $environment);
checkOidc(is_resource($process), 'Could not start test provider');
fclose($pipes[0]);

$cachePath = sys_get_temp_dir() . '/access-web-oidc-jwks/' . hash('sha256', $base) . '.json';
$fixture = [
    'jwks' => ['keys' => [['kid' => 'key-1', 'kty' => 'RSA', 'use' => 'sig', 'x5c' => [$x5c]]]],
    'authorization' => [],
    'refresh' => ['access_token' => 'refreshed-access', 'expires_in' => 3600],
];
$claims = ['iss' => $base, 'aud' => 'access-web', 'sub' => 'test-user',
    'nonce' => 'test-nonce', 'exp' => time() + 3600, 'iat' => time()];
$_SESSION = [];

try {
    $ready = false;
    for ($attempt = 0; $attempt < 40; $attempt++) {
        $socket = @fsockopen('127.0.0.1', (int) parse_url($base, PHP_URL_PORT), $errno, $error, 0.1);
        if (is_resource($socket)) {
            fclose($socket);
            $ready = true;
            break;
        }
        usleep(100000);
    }
    checkOidc($ready, 'Test provider did not start');
    $client = new OidcClient();
    $logoutUrl = $client->logoutUrl('test-id-token');
    parse_str((string) parse_url($logoutUrl, PHP_URL_QUERY), $logoutParameters);
    checkOidc($client->isTrustedLogoutUrl($logoutUrl) &&
        ($logoutParameters['post_logout_redirect_uri'] ?? null) === 'http://127.0.0.1/' &&
        ($logoutParameters['client_id'] ?? null) === 'access-web', 'Logout URL or registered return URI is invalid');
    foreach (['https://evil.example/logout', $base . '.evil.example/protocol/openid-connect/logout?x=1',
        $base . '/protocol/openid-connect/auth?x=1', $logoutUrl . "\r\nX-Test: injected"] as $untrustedUrl) {
        checkOidc(!$client->isTrustedLogoutUrl($untrustedUrl), 'Untrusted logout URL accepted');
    }
    putenv('ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI=https://evil.example/');
    rejectsOidc(fn () => new OidcClient(), 'Cross-origin post-logout URI accepted');
    putenv('ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI');
    rejectsOidc(fn () => new OidcClient(), 'Missing post-logout URI accepted');
    putenv('ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI=http://127.0.0.1/');

    $fixture['authorization'] = ['id_token' => signedToken($claims, $key),
        'access_token' => 'first-access', 'expires_in' => 3600];
    writeFixture($fixturePath, $fixture);
    $client->complete('code', 'test-nonce', 'verifier');
    checkOidc($client->accessToken() === 'first-access' && !isset($_SESSION['oidc_refresh_token']),
        'String audience or optional refresh token failed');
    checkOidc(count(file($certsLog)) === 1, 'JWKS was not fetched');

    foreach ([
        'expired token' => ['exp' => time() - 1],
        'future issuance' => ['iat' => time() + 3600],
        'future validity' => ['nbf' => time() + 3600],
        'invalid validity type' => ['nbf' => null],
        'missing issuance' => ['iat' => null],
    ] as $case => $changes) {
        $invalidClaims = array_replace($claims, $changes);
        if (array_key_exists('iat', $changes) && $changes['iat'] === null) {
            unset($invalidClaims['iat']);
        }
        $fixture['authorization']['id_token'] = signedToken($invalidClaims, $key);
        writeFixture($fixturePath, $fixture);
        rejectsOidc(fn () => $client->complete('code', 'test-nonce', 'verifier'),
            $case . ' was accepted');
    }
    $fixture['authorization']['id_token'] = signedToken($claims, $key);

    $claims['aud'] = ['other-api', 'access-web'];
    $claims['azp'] = 'access-web';
    $fixture['authorization']['id_token'] = signedToken($claims, $key);
    $fixture['authorization']['refresh_token'] = 'original-refresh';
    writeFixture($fixturePath, $fixture);
    $client->complete('code', 'test-nonce', 'verifier');
    checkOidc(count(file($certsLog)) === 1, 'Fresh matching JWKS was fetched again');
    $_SESSION['oidc_expires_at'] = time() - 1;
    checkOidc($client->accessToken() === 'refreshed-access' &&
        $_SESSION['oidc_refresh_token'] === 'original-refresh', 'Refresh did not preserve old refresh token');

    unset($claims['azp']);
    $fixture['authorization']['id_token'] = signedToken($claims, $key);
    writeFixture($fixturePath, $fixture);
    rejectsOidc(fn () => $client->complete('code', 'test-nonce', 'verifier'),
        'Multiple audiences without azp were accepted');

    $claims['azp'] = 'wrong-client';
    $fixture['authorization']['id_token'] = signedToken($claims, $key);
    writeFixture($fixturePath, $fixture);
    rejectsOidc(fn () => $client->complete('code', 'test-nonce', 'verifier'),
        'Wrong authorized party was accepted');

    $claims['azp'] = 'access-web';
    $fixture['authorization']['id_token'] = signedToken($claims, $key, 'key-2');
    writeFixture($fixturePath, $fixture);
    rejectsOidc(fn () => $client->complete('code', 'test-nonce', 'verifier'),
        'Unknown signing key was accepted');
    checkOidc(count(file($certsLog)) === 2, 'Unknown kid did not refresh JWKS');

    $fixture['jwks']['keys'][0]['kid'] = 'key-2';
    writeFixture($fixturePath, $fixture);
    $client->complete('code', 'test-nonce', 'verifier');
    checkOidc(count(file($certsLog)) === 3, 'New signing key was not fetched');

    $fixture['authorization']['id_token'] = substr($fixture['authorization']['id_token'], 0, -2) . 'zz';
    writeFixture($fixturePath, $fixture);
    rejectsOidc(fn () => $client->complete('code', 'test-nonce', 'verifier'),
        'Tampered signature was accepted');

    unset($_SESSION['oidc_access_token']);
    checkOidc((new GatewayClient('explicit-token')) instanceof GatewayClient,
        'Gateway constructor required an OIDC session');
    echo "OidcClient tests passed\n";
} finally {
    proc_terminate($process);
    proc_close($process);
    foreach ([$fixturePath, $certsLog, $directory . '/server.log', $directory . '/server.err', $cachePath] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    rmdir($directory);
}
