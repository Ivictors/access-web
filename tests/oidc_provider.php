<?php
declare(strict_types=1);

$fixture = json_decode((string) file_get_contents((string) getenv('OIDC_TEST_FIXTURE')), true);
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
header('Content-Type: application/json');

if (str_ends_with((string) $path, '/certs')) {
    file_put_contents((string) getenv('OIDC_TEST_CERTS_LOG'), "certs\n", FILE_APPEND | LOCK_EX);
    echo json_encode($fixture['jwks']);
} elseif (str_ends_with((string) $path, '/userinfo')) {
    echo json_encode(['sub' => 'test-user']);
} elseif (str_ends_with((string) $path, '/token')) {
    parse_str((string) file_get_contents('php://input'), $fields);
    echo json_encode(($fields['grant_type'] ?? '') === 'refresh_token'
        ? $fixture['refresh'] : $fixture['authorization']);
} else {
    http_response_code(404);
    echo '{}';
}
