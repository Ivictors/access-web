<?php
declare(strict_types=1);

function checkHttp(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

function httpRequest(string $url, string $sessionId, ?array $fields = null): array
{
    $handle = curl_init($url);
    curl_setopt_array($handle, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_COOKIE => 'access_web_session=' . $sessionId,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_HEADER => true,
    ]);
    if ($fields !== null) {
        curl_setopt($handle, CURLOPT_POST, true);
        curl_setopt($handle, CURLOPT_POSTFIELDS, http_build_query($fields));
    }
    $response = curl_exec($handle);
    $status = curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
    curl_close($handle);
    checkHttp(is_string($response), 'Web request failed');
    return [$status, $response];
}

$directory = sys_get_temp_dir() . '/access-web-oidc-http-' . bin2hex(random_bytes(6));
mkdir($directory, 0700);
$listener = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
checkHttp(is_resource($listener), 'Could not reserve web port');
$address = stream_socket_get_name($listener, false);
fclose($listener);
$environment = getenv();
$environment['ACCESS_WEB_OIDC_ENABLED'] = 'true';
$environment['ACCESS_OIDC_PUBLIC_BASE_URL'] = 'http://127.0.0.1:8180/realms/test';
$environment['ACCESS_OIDC_INTERNAL_BASE_URL'] = 'http://127.0.0.1:8180/realms/test';
$environment['ACCESS_OIDC_CLIENT_ID'] = 'access-web';
$environment['ACCESS_OIDC_CLIENT_SECRET'] = '';
$environment['ACCESS_OIDC_REDIRECT_URI'] = 'http://' . $address . '/?oidc_callback=1';
$environment['ACCESS_OIDC_POST_LOGOUT_REDIRECT_URI'] = 'http://' . $address . '/';
$process = proc_open([PHP_BINARY, '-S', $address, '-t', __DIR__ . '/../public'],
    [0 => ['pipe', 'r'], 1 => ['file', $directory . '/server.log', 'w'],
        2 => ['file', $directory . '/server.err', 'w']], $pipes, null, $environment);
checkHttp(is_resource($process), 'Could not start web server');
fclose($pipes[0]);
$url = 'http://' . $address . '/';
$sessionId = bin2hex(random_bytes(16));

try {
    $ready = false;
    for ($attempt = 0; $attempt < 40; $attempt++) {
        $socket = @fsockopen('127.0.0.1', (int) parse_url($url, PHP_URL_PORT), $errno, $error, 0.1);
        if (is_resource($socket)) {
            fclose($socket);
            $ready = true;
            break;
        }
        usleep(100000);
    }
    checkHttp($ready, 'Web server did not start');

    session_name('access_web_session');
    session_id($sessionId);
    session_start();
    $_SESSION['oidc_state'] = 'expected-state';
    $_SESSION['oidc_nonce'] = 'expected-nonce';
    $_SESSION['oidc_verifier'] = 'expected-verifier';
    session_write_close();
    [$status, $response] = httpRequest($url . '?oidc_callback=1&state=expected-state&error=access_denied', $sessionId);
    checkHttp($status === 400 && str_contains($response, 'Login cancelado no provedor') &&
        !str_contains($response, 'Acesso administrativo') && str_contains($response, 'Voltar ao início'),
        'Provider cancellation was not reported');

    session_id($sessionId);
    session_start();
    checkHttp(!isset($_SESSION['oidc_state']), 'Callback state was not consumed');
    $_SESSION['oidc_state'] = 'expected-state';
    $_SESSION['oidc_nonce'] = 'expected-nonce';
    $_SESSION['oidc_verifier'] = 'expected-verifier';
    session_write_close();
    [$status, $response] = httpRequest($url . '?oidc_callback=1&state=wrong-state&code=code', $sessionId);
    checkHttp($status === 400 && str_contains($response, 'Resposta de login') &&
        !str_contains($response, 'Acesso administrativo'), 'Invalid state rendered the login page');

    session_id($sessionId);
    session_start();
    $_SESSION['oidc_state'] = 'expected-state';
    $_SESSION['oidc_nonce'] = 'expected-nonce';
    $_SESSION['oidc_verifier'] = 'expected-verifier';
    session_write_close();
    [$status, $response] = httpRequest($url . '?oidc_callback=1&state=expected-state', $sessionId);
    checkHttp($status === 400 && str_contains($response, 'Resposta de login') &&
        !str_contains($response, 'Acesso administrativo'), 'Missing code rendered the login page');

    session_id($sessionId);
    session_start();
    $_SESSION['oidc_state'] = 'expected-state';
    $_SESSION['oidc_nonce'] = 'expected-nonce';
    $_SESSION['oidc_verifier'] = 'expected-verifier';
    session_write_close();
    [$status, $response] = httpRequest($url . '?oidc_callback=1&state=expected-state&code=code', $sessionId);
    checkHttp($status === 503 && str_contains($response, 'Não foi possível concluir o login') &&
        !str_contains($response, 'Acesso administrativo'), 'Failed completion rendered the login page');

    session_id($sessionId);
    session_start();
    $_SESSION['authenticated'] = true;
    $_SESSION['last_activity'] = time();
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $_SESSION['oidc_id_token'] = 'test-id-token';
    $csrf = $_SESSION['csrf_token'];
    session_write_close();
    [$status, $response] = httpRequest($url, $sessionId, ['action' => 'logout', 'csrf_token' => $csrf]);
    checkHttp($status === 303 && str_contains($response, "Location: /\r\n"),
        'Logout did not fall back to local redirect');
    [$status, $response] = httpRequest($url, $sessionId);
    checkHttp($status === 200 && str_contains($response, 'Acesso administrativo') &&
        !str_contains($response, 'UUID do dispositivo'), 'Local session survived failed SSO logout');
    echo "OIDC HTTP flow tests passed\n";
} finally {
    proc_terminate($process);
    proc_close($process);
    foreach ([$directory . '/server.log', $directory . '/server.err'] as $file) {
        if (is_file($file)) {
            unlink($file);
        }
    }
    rmdir($directory);
}
