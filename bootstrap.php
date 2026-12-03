<?php
/**
 * Bootstrap GESIMMO Pro - Architecture mono-agence indépendante
 * - Charge la configuration externalisée (config/config.local.php ou variables d'environnement)
 * - Gère les erreurs JSON sans fuite technique
 * - Configure les en-têtes CORS compatibles cookies HttpOnly
 */

error_reporting(E_ALL & ~E_DEPRECATED & ~E_USER_DEPRECATED);
ini_set('display_errors', '0');
if (!ini_get('date.timezone')) {
    date_default_timezone_set('UTC');
}

set_error_handler(function ($errno, $errstr, $errfile, $errline) {
    if (!(error_reporting() & $errno)) {
        return false;
    }
    error_log("GESIMMO PHP Error [$errno]: $errstr in $errfile:$errline");
    $nonFatal = E_WARNING | E_NOTICE | E_USER_WARNING | E_USER_NOTICE | E_DEPRECATED | E_USER_DEPRECATED;
    if (defined('E_STRICT')) {
        $nonFatal |= E_STRICT;
    }
    if ($errno & $nonFatal) {
        return true;
    }
    if (ob_get_level() > 0) {
        ob_clean();
    }
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=UTF-8');
    }
    echo json_encode(['message' => 'Erreur interne du serveur.'], JSON_UNESCAPED_UNICODE);
    exit;
});

set_exception_handler(function ($e) {
    error_log("GESIMMO Uncaught Exception: " . $e->getMessage() . " in " . $e->getFile() . ":" . $e->getLine());
    if (ob_get_level() > 0) {
        ob_clean();
    }
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=UTF-8');
    }
    echo json_encode(['message' => 'Erreur interne du serveur.'], JSON_UNESCAPED_UNICODE);
    exit;
});

function gesimmoLoadConfig(): array
{
    $defaults = [
        'APP_VERSION' => getenv('GESIMMO_APP_VERSION') ?: '1.1.0',
        'DB_HOST' => getenv('GESIMMO_DB_HOST') ?: (getenv('DB_HOST') ?: ''),
        'DB_NAME' => getenv('GESIMMO_DB_NAME') ?: (getenv('DB_NAME') ?: ''),
        'DB_USER' => getenv('GESIMMO_DB_USER') ?: (getenv('DB_USER') ?: ''),
        'DB_PASS' => getenv('GESIMMO_DB_PASS') !== false ? getenv('GESIMMO_DB_PASS') : (getenv('DB_PASS') ?: ''),
        'DB_CHARSET' => getenv('GESIMMO_DB_CHARSET') ?: 'utf8mb4',
        'COOKIE_SECURE' => 'auto',
        'CENTRAL_API_URL' => getenv('GESIMMO_CENTRAL_API_URL') ?: 'https://licence.allianceinformatique.net/api/',
        'CENTRAL_PUBLIC_KEY' => getenv('GESIMMO_CENTRAL_PUBLIC_KEY') ?: '',
        'CENTRAL_PUBLIC_KEY_PREVIOUS' => getenv('GESIMMO_CENTRAL_PUBLIC_KEY_PREVIOUS') ?: '',
        'CENTRAL_PUBLIC_KEY_PATH' => getenv('GESIMMO_CENTRAL_PUBLIC_KEY_PATH') ?: '',
        'LICENSE_SYNC_INTERVAL_SECONDS' => (int)(getenv('GESIMMO_LICENSE_SYNC_INTERVAL') ?: 900),
        'DEFAULT_OFFLINE_GRACE_HOURS' => (int)(getenv('GESIMMO_OFFLINE_GRACE_HOURS') ?: 168),
        'LEGACY_TRANSITION_DAYS' => (int)(getenv('GESIMMO_LEGACY_TRANSITION_DAYS') ?: 30),
        'TWILIO_ACCOUNT_SID' => getenv('TWILIO_ACCOUNT_SID') ?: '',
        'TWILIO_AUTH_TOKEN' => getenv('TWILIO_AUTH_TOKEN') ?: '',
        'TWILIO_WHATSAPP_FROM' => getenv('TWILIO_WHATSAPP_FROM') ?: '',
        'TWILIO_STATUS_CALLBACK_URL' => getenv('TWILIO_STATUS_CALLBACK_URL') ?: '',
        'TWILIO_CONFIG_ENCRYPTION_KEY' => getenv('TWILIO_CONFIG_ENCRYPTION_KEY') ?: '',
        'MAX_VISUAL_ASSET_BYTES' => (int)(getenv('GESIMMO_MAX_VISUAL_ASSET_BYTES') ?: 3145728),
    ];

    $localConfigFile = __DIR__ . '/config.local.php';
    if (is_file($localConfigFile)) {
        $loaded = require $localConfigFile;
        if (is_array($loaded)) {
            $defaults = array_merge($defaults, $loaded);
        }
    }

    return $defaults;
}

function gesimmoIsHttps(): bool
{
    if (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') {
        return true;
    }
    if (!empty($_SERVER['HTTP_X_FORWARDED_PROTO']) && strtolower((string)$_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
        return true;
    }
    return isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443;
}

function gesimmoSendSecurityHeaders(): void
{
    if (headers_sent()) {
        return;
    }
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    $host = $_SERVER['HTTP_HOST'] ?? '';

    if ($origin !== '' && $host !== '') {
        $parsedOriginHost = parse_url($origin, PHP_URL_HOST);
        $currentHostOnly = explode(':', $host)[0];
        if ($parsedOriginHost && strcasecmp($parsedOriginHost, $currentHostOnly) === 0) {
            header("Access-Control-Allow-Origin: $origin");
            header("Access-Control-Allow-Credentials: true");
            header("Vary: Origin");
        }
    }

    header("Content-Type: application/json; charset=UTF-8");
    header("Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS");
    header("Access-Control-Allow-Headers: Content-Type, X-CSRF-Token, X-Requested-With");
    header("X-Content-Type-Options: nosniff");
    header("Cache-Control: no-store, no-cache, must-revalidate, max-age=0");
}

function gesimmoUuid(): string
{
    $bytes = random_bytes(16);
    $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
    $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
}

function gesimmoJson(int $statusCode, $payload): void
{
    if (ob_get_level() > 0) {
        ob_clean();
    }
    if (!headers_sent()) {
        http_response_code($statusCode);
        header('Content-Type: application/json; charset=UTF-8');
    }
    $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    echo $json !== false ? $json : '{"message":"Erreur d\'encodage JSON."}';
    exit;
}

function gesimmoCreatePdo(array $config): PDO
{
    if (!class_exists('PDO') || !extension_loaded('pdo_mysql')) {
        gesimmoJson(503, [
            'code' => 'PDO_MYSQL_MISSING',
            'message' => 'Extension PHP pdo_mysql manquante sur cet hébergement.'
        ]);
    }

    if (empty($config['DB_HOST']) || empty($config['DB_NAME']) || empty($config['DB_USER'])) {
        gesimmoJson(503, [
            'code' => 'DB_CONFIG_MISSING',
            'message' => 'Configuration base de données manquante. Veuillez configurer config/config.local.php ou les variables d\'environnement DB_*.'
        ]);
    }

    $dsn = sprintf(
        'mysql:host=%s;dbname=%s;charset=%s',
        $config['DB_HOST'],
        $config['DB_NAME'],
        $config['DB_CHARSET'] ?: 'utf8mb4'
    );

    try {
        return new PDO($dsn, $config['DB_USER'], (string)$config['DB_PASS'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
    } catch (PDOException $e) {
        error_log("GESIMMO MySQL Connect Error: " . $e->getMessage());
        gesimmoJson(503, [
            'code' => 'DB_CONNECTION_ERROR',
            'message' => 'Impossible de se connecter à la base de données MySQL. Vérifiez config/config.local.php.'
        ]);
    }
}

