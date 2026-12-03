<?php
/**
 * Client de communication et de vérification de licence centrale — GESIMMO Pro
 * Communique en HTTPS avec https://licence.allianceinformatique.net/api/
 * - Vérification RSA-SHA256 des réponses signées
 * - Auto-enregistrement (Option A : pending_activation pour nouvelles installations, transition 30 jours pour existantes)
 * - Tolérance hors-ligne 7 jours (168h) sur état cryptographiquement vérifié
 * - Application immédiate des suspensions confirmées
 * - Contrôle d'accès par module côté backend
 */

class CentralLicenseClientService
{
    /** @var PDO */
    private $pdo;
    /** @var array */
    private $config;
    /** @var string */
    private $rootDir;
    /** @var array|null */
    private $cachedPublicStatus = null;
    /** @var string */
    private $runtimePublicKey = '';

    public const MODULE_CODES = [
        'owners',
        'properties',
        'tenants',
        'recovery',
        'encaissements',
        'operationJournal',
        'ownerPayments',
        'preFinancing',
        'expenses',
        'agencyAccounting',
        'waterMeters',
        'electricityMeters',
        'reports',
        'documents',
        'whatsappCampaigns',
    ];

    public const SUPPORT_DEFAULT = [
        'company' => 'Alliance Informatique',
        'phones' => '+229 01 69 43 34 31 / +229 01 94 98 51 00 / +229 01 68 00 54 36',
        'email' => 'contact@allianceinformatique.net',
        'website' => 'https://allianceinformatique.net',
    ];

    public function __construct(PDO $pdo, array $config, string $rootDir)
    {
        $this->pdo = $pdo;
        $this->config = $config;
        $this->rootDir = rtrim($rootDir, '/\\');
    }

    public static function defaultModulesMap(string $defaultStatus = 'active'): array
    {
        $map = [];
        foreach (self::MODULE_CODES as $code) {
            $map[$code] = $defaultStatus;
        }
        return $map;
    }

    /**
     * Assure une UTF-8 valide identique au serveur central
     * @param mixed $value
     */
    private static function sanitizeUtf8($value)
    {
        if (is_string($value)) {
            if (function_exists('mb_check_encoding') && !mb_check_encoding($value, 'UTF-8')) {
                return mb_convert_encoding($value, 'UTF-8', 'UTF-8');
            }
            return $value;
        }
        if (!is_array($value)) {
            return $value;
        }
        $out = [];
        foreach ($value as $k => $v) {
            $cleanKey = is_string($k) ? self::sanitizeUtf8($k) : $k;
            $out[$cleanKey] = self::sanitizeUtf8($v);
        }
        return $out;
    }

    /**
     * Sérialisation JSON canonique identique au serveur central
     * @param mixed $value
     */
    private static function canonicalize($value)
    {
        if (!is_array($value)) {
            return is_string($value) ? self::sanitizeUtf8($value) : $value;
        }
        if ($value === []) {
            return [];
        }
        $keys = array_keys($value);
        if ($keys === range(0, count($value) - 1)) {
            $out = [];
            foreach ($value as $item) {
                $out[] = self::canonicalize($item);
            }
            return $out;
        }
        ksort($value, SORT_STRING);
        $out = [];
        foreach ($value as $k => $v) {
            $cleanKey = is_string($k) ? self::sanitizeUtf8($k) : (string)$k;
            $out[$cleanKey] = self::canonicalize($v);
        }
        return $out;
    }

    private static function canonicalJson($value): string
    {
        $normalized = self::canonicalize($value);
        $flags = JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES;
        if (defined('JSON_INVALID_UTF8_SUBSTITUTE')) {
            $flags |= JSON_INVALID_UTF8_SUBSTITUTE;
        }
        $json = json_encode($normalized, $flags);
        return $json !== false ? $json : '{}';
    }

    private static function parseUtcTimestamp(?string $dateStr): int
    {
        $dateStr = trim((string)$dateStr);
        if ($dateStr === '') {
            return 0;
        }
        try {
            if (preg_match('/^\d{4}-\d{2}-\d{2}(?:\s+\d{2}:\d{2}:\d{2})?$/', $dateStr)) {
                $dt = new DateTimeImmutable($dateStr, new DateTimeZone('UTC'));
                return $dt->getTimestamp();
            }
            $dt = new DateTimeImmutable($dateStr);
            return $dt->getTimestamp();
        } catch (\Throwable $e) {
            return 0;
        }
    }

    private function getInstallationFilePath(): string
    {
        return $this->rootDir . '/config/installation.json';
    }

    private function readInstallationFile(): ?array
    {
        $path = $this->getInstallationFilePath();
        if (!is_file($path)) {
            return null;
        }
        $raw = @file_get_contents($path);
        $decoded = $raw ? json_decode($raw, true) : null;
        return is_array($decoded) ? $decoded : null;
    }

    private function writeInstallationFile(array $data): void
    {
        $path = $this->getInstallationFilePath();
        $dir = dirname($path);
        if (is_dir($dir) && is_writable($dir)) {
            @file_put_contents($path, json_encode($data, JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT), LOCK_EX);
        }
    }

    private function detectExistingInstallation(): bool
    {
        foreach (['users', 'owners', 'properties', 'tenants', 'payments'] as $tbl) {
            try {
                if ((int)$this->pdo->query("SELECT COUNT(*) FROM $tbl")->fetchColumn() > 0) {
                    return true;
                }
            } catch (\Throwable $e) {}
        }
        return false;
    }

    private function buildServerFingerprint(): string
    {
        $parts = [
            (string)($this->config['DB_HOST'] ?? ''),
            (string)($this->config['DB_NAME'] ?? ''),
            (string)realpath($this->rootDir),
            php_uname('n'),
        ];
        return hash('sha256', implode('|', $parts));
    }

    private function detectCurrentDomainUrl(): string
    {
        $host = trim((string)($_SERVER['HTTP_HOST'] ?? ''));
        if ($host === '') {
            return '';
        }
        $scheme = gesimmoIsHttps() ? 'https' : 'http';
        return $scheme . '://' . $host;
    }

    public static function normalizePem(string $pem, string $fallbackHeader = 'PUBLIC KEY'): string
    {
        $pem = trim($pem);
        if ($pem === '') {
            return '';
        }
        $pem = str_replace(['\\r\\n', '\\n', "\r\n", "\r"], "\n", $pem);

        if (preg_match('/-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----/s', $pem, $m)) {
            $label = trim((string)$m[1]);
            $body = preg_replace('/\s+/', '', (string)$m[2]);
            if ($body === '') {
                return '';
            }
            $wrapped = trim(chunk_split($body, 64, "\n"));
            return "-----BEGIN {$label}-----\n{$wrapped}\n-----END {$label}-----\n";
        }

        $clean = preg_replace('/\s+/', '', $pem);
        if ($clean !== '' && preg_match('/^[A-Za-z0-9+\/=]+$/', $clean) && strlen($clean) > 64) {
            $wrapped = trim(chunk_split($clean, 64, "\n"));
            return "-----BEGIN {$fallbackHeader}-----\n{$wrapped}\n-----END {$fallbackHeader}-----\n";
        }

        return $pem;
    }

    public static function computeKeyId(string $publicPem): string
    {
        $normalized = self::normalizePem($publicPem, 'PUBLIC KEY');
        if ($normalized === '') {
            return '';
        }
        if (function_exists('openssl_pkey_get_public') && function_exists('openssl_pkey_get_details')) {
            $res = @openssl_pkey_get_public($normalized);
            if ($res !== false) {
                $details = @openssl_pkey_get_details($res);
                if (!empty($details['key'])) {
                    $normalized = self::normalizePem((string)$details['key'], 'PUBLIC KEY');
                }
            }
        }
        if (preg_match('/-----BEGIN PUBLIC KEY-----\s*(.*?)\s*-----END PUBLIC KEY-----/s', $normalized, $m)) {
            $b64 = preg_replace('/\s+/', '', (string)$m[1]);
            $der = base64_decode($b64, true);
            if ($der !== false && $der !== '') {
                return substr(hash('sha256', $der), 0, 16);
            }
        }
        return substr(hash('sha256', trim($normalized)), 0, 16);
    }

    /**
     * @return string|false
     */
    private static function decodeSignatureB64(string $signatureB64)
    {
        $clean = preg_replace('/\s+/', '', trim($signatureB64));
        if ($clean === '') {
            return false;
        }
        $decoded = base64_decode($clean, true);
        if ($decoded !== false) {
            return $decoded;
        }
        $b64Url = strtr($clean, '-_', '+/');
        $pad = strlen($b64Url) % 4;
        if ($pad > 0) {
            $b64Url .= str_repeat('=', 4 - $pad);
        }
        return base64_decode($b64Url, true);
    }

    private static function drainOpenSslErrors(): string
    {
        if (!function_exists('openssl_error_string')) {
            return '';
        }
        $errors = [];
        while (($err = openssl_error_string()) !== false) {
            $errors[] = $err;
            if (count($errors) >= 3) {
                break;
            }
        }
        return implode(' | ', $errors);
    }

    private function getPinnedPublicKeys(): array
    {
        $primary = self::normalizePem((string)($this->config['CENTRAL_PUBLIC_KEY'] ?? ''), 'PUBLIC KEY');
        if ($primary === '') {
            $path = trim((string)($this->config['CENTRAL_PUBLIC_KEY_PATH'] ?? ''));
            if ($path !== '' && is_file($path)) {
                $primary = self::normalizePem((string)file_get_contents($path), 'PUBLIC KEY');
            }
        }
        $previous = self::normalizePem((string)($this->config['CENTRAL_PUBLIC_KEY_PREVIOUS'] ?? ''), 'PUBLIC KEY');

        $keys = [];
        if ($primary !== '') {
            $keys[] = ['source' => 'pinned_primary', 'pem' => $primary, 'keyId' => self::computeKeyId($primary)];
        }
        if ($previous !== '' && $previous !== $primary) {
            $keys[] = ['source' => 'pinned_previous', 'pem' => $previous, 'keyId' => self::computeKeyId($previous)];
        }
        return $keys;
    }

    private function hasPinnedPublicKey(): bool
    {
        return count($this->getPinnedPublicKeys()) > 0;
    }

    private function getConfiguredPublicKey(): string
    {
        $pinned = $this->getPinnedPublicKeys();
        if (!empty($pinned)) {
            return $pinned[0]['pem'];
        }
        if ($this->runtimePublicKey !== '') {
            return $this->runtimePublicKey;
        }
        $fileData = $this->readInstallationFile();
        if ($fileData && !empty($fileData['cachedPublicKey'])) {
            return self::normalizePem((string)$fileData['cachedPublicKey'], 'PUBLIC KEY');
        }
        return '';
    }

    private function getActiveKeyId(): string
    {
        $pub = $this->getConfiguredPublicKey();
        return $pub !== '' ? self::computeKeyId($pub) : '';
    }

    private function getCentralBaseUrl(): string
    {
        $url = trim((string)($this->config['CENTRAL_API_URL'] ?? 'https://licence.allianceinformatique.net/api/'));
        return rtrim($url, '/') . '/';
    }

    private function ensureLocalStateRow(): array
    {
        $row = $this->pdo->query("SELECT * FROM agencyLicenseState WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        if ($row) {
            return $row;
        }

        $fileSeed = $this->readInstallationFile();
        $uuid = !empty($fileSeed['installationUuid']) ? (string)$fileSeed['installationUuid'] : gesimmoUuid();
        $apiToken = !empty($fileSeed['apiToken']) ? (string)$fileSeed['apiToken'] : bin2hex(random_bytes(32));
        $isExisting = $this->detectExistingInstallation();
        $installKind = $isExisting ? 'legacy' : 'new';
        $now = gmdate('Y-m-d H:i:s');
        $transitionDays = max(1, (int)($this->config['LEGACY_TRANSITION_DAYS'] ?? 30));
        $transitionStarted = $isExisting ? $now : null;
        $transitionEnds = $isExisting ? gmdate('Y-m-d H:i:s', time() + ($transitionDays * 86400)) : null;
        $graceHours = max(1, (int)($this->config['DEFAULT_OFFLINE_GRACE_HOURS'] ?? 168));
        $defaultModules = json_encode(self::defaultModulesMap('active'));

        $this->pdo->prepare(
            "INSERT INTO agencyLicenseState (
                id, installationUuid, apiToken, installKind, registeredCentrally,
                transitionStartedAt, transitionEndsAt, installationStatus, licenseStatus,
                offlineGraceHours, allowedModulesJson, supportJson, updatedAt
            ) VALUES (1, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)"
        )->execute([
            $uuid,
            $apiToken,
            $installKind,
            $transitionStarted,
            $transitionEnds,
            $isExisting ? 'active' : 'pending',
            $isExisting ? 'active' : 'pending_activation',
            $graceHours,
            $defaultModules,
            json_encode(self::SUPPORT_DEFAULT, JSON_UNESCAPED_UNICODE),
            $now,
        ]);

        $pub = $this->getConfiguredPublicKey();
        $this->writeInstallationFile([
            'installationUuid' => $uuid,
            'apiToken' => $apiToken,
            'installKind' => $installKind,
            'createdAt' => $now,
            'cachedPublicKey' => $pub,
            'cachedKeyId' => $pub !== '' ? self::computeKeyId($pub) : '',
        ]);

        return $this->pdo->query("SELECT * FROM agencyLicenseState WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC);
    }

    private function httpCall(string $endpoint, string $method = 'POST', ?array $body = null, array $headers = []): array
    {
        $url = $this->getCentralBaseUrl() . ltrim($endpoint, '/');
        $method = strtoupper($method);
        $jsonBody = ($body !== null && $method !== 'GET')
            ? json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
            : null;

        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            $hdrs = ['Accept: application/json'];
            if ($method !== 'GET') {
                $hdrs[] = 'Content-Type: application/json';
            }
            foreach ($headers as $k => $v) {
                $hdrs[] = "$k: $v";
            }
            curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
            if ($method === 'GET') {
                curl_setopt($ch, CURLOPT_HTTPGET, true);
            } else {
                curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
            }
            curl_setopt($ch, CURLOPT_HTTPHEADER, $hdrs);
            curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, 5);
            curl_setopt($ch, CURLOPT_TIMEOUT, 8);
            curl_setopt($ch, CURLOPT_FOLLOWLOCATION, true);
            if (defined('CURL_REDIR_POST_ALL')) {
                curl_setopt($ch, CURLOPT_POSTREDIR, CURL_REDIR_POST_ALL);
            }
            curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
            curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
            if ($jsonBody !== null && $method !== 'GET') {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $jsonBody);
            }
            $resp = curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err = curl_error($ch);
            curl_close($ch);

            if ($resp === false) {
                throw new RuntimeException($err !== '' ? $err : 'Serveur central injoignable');
            }
            $decoded = json_decode($resp, true);
            return ['status' => $code, 'data' => is_array($decoded) ? $decoded : null, 'raw' => $resp];
        }

        // Fallback stream context si curl absent
        $hdrLines = "Accept: application/json\r\n";
        if ($method !== 'GET') {
            $hdrLines .= "Content-Type: application/json\r\n";
        }
        foreach ($headers as $k => $v) {
            $hdrLines .= "$k: $v\r\n";
        }
        $httpOpts = [
            'method' => $method,
            'header' => $hdrLines,
            'timeout' => 5,
            'ignore_errors' => true,
        ];
        if ($jsonBody !== null && $method !== 'GET') {
            $httpOpts['content'] = $jsonBody;
        }
        $ctx = stream_context_create(['http' => $httpOpts]);
        $resp = @file_get_contents($url, false, $ctx);
        if ($resp === false) {
            throw new RuntimeException('Serveur central injoignable');
        }
        $code = 200;
        if (isset($http_response_header[0]) && preg_match('/\s(\d{3})\s/', $http_response_header[0], $m)) {
            $code = (int)$m[1];
        }
        $decoded = json_decode($resp, true);
        return ['status' => $code, 'data' => is_array($decoded) ? $decoded : null, 'raw' => $resp];
    }

    private function fetchCentralPublicKeyInfo(): array
    {
        try {
            $res = $this->httpCall('public-key', 'GET');
            if ($res['status'] === 200 && !empty($res['data']['publicKey'])) {
                $pem = self::normalizePem((string)$res['data']['publicKey'], 'PUBLIC KEY');
                $keyId = !empty($res['data']['keyId']) ? (string)$res['data']['keyId'] : self::computeKeyId($pem);
                return ['ok' => $pem !== '', 'pem' => $pem, 'keyId' => $keyId, 'status' => $res['status']];
            }
            return ['ok' => false, 'pem' => '', 'keyId' => '', 'status' => $res['status']];
        } catch (\Throwable $e) {
            return ['ok' => false, 'pem' => '', 'keyId' => '', 'status' => 0, 'error' => $e->getMessage()];
        }
    }

    private function verifyCentralSignatureDetailed(
        array $payload,
        string $signatureB64,
        string $expectedUuid,
        string $serverEnvelopeKeyId = ''
    ): array {
        if (($payload['installationUuid'] ?? '') !== $expectedUuid) {
            return [
                'ok' => false,
                'step' => 'verify_uuid',
                'localKeyId' => $this->getActiveKeyId(),
                'serverKeyId' => $serverEnvelopeKeyId,
                'message' => 'Identifiant installationUuid incohérent dans la réponse signée du serveur central.',
            ];
        }
        if ($signatureB64 === '' || !function_exists('openssl_verify') || !function_exists('openssl_pkey_get_public')) {
            return [
                'ok' => false,
                'step' => 'openssl_unavailable',
                'localKeyId' => $this->getActiveKeyId(),
                'serverKeyId' => $serverEnvelopeKeyId,
                'message' => 'Extension PHP OpenSSL indisponible ou signature absente dans la réponse centrale.',
            ];
        }

        $sig = self::decodeSignatureB64($signatureB64);
        if ($sig === false || $sig === '') {
            return [
                'ok' => false,
                'step' => 'decode_signature',
                'localKeyId' => $this->getActiveKeyId(),
                'serverKeyId' => $serverEnvelopeKeyId,
                'message' => 'Format de signature Base64 invalide dans la réponse du serveur central.',
            ];
        }

        $canonical = self::canonicalJson($payload);
        $pinnedKeys = $this->getPinnedPublicKeys();

        if (!empty($pinnedKeys)) {
            $primaryKeyId = $pinnedKeys[0]['keyId'];
            $parsedAny = false;
            $openSslErr = '';

            foreach ($pinnedKeys as $entry) {
                $pubRes = @openssl_pkey_get_public($entry['pem']);
                if ($pubRes === false) {
                    $openSslErr = self::drainOpenSslErrors();
                    continue;
                }
                $parsedAny = true;
                $verified = @openssl_verify($canonical, $sig, $pubRes, OPENSSL_ALGO_SHA256);
                if ($verified === 1) {
                    return [
                        'ok' => true,
                        'step' => 'verified',
                        'keySource' => $entry['source'],
                        'localKeyId' => $entry['keyId'],
                        'serverKeyId' => $serverEnvelopeKeyId ?: $entry['keyId'],
                    ];
                }
            }

            if (!$parsedAny) {
                return [
                    'ok' => false,
                    'step' => 'parse_public_key',
                    'localKeyId' => $primaryKeyId,
                    'serverKeyId' => $serverEnvelopeKeyId,
                    'message' => 'Clé publique CENTRAL_PUBLIC_KEY invalide ou mal formatée dans config/config.local.php.' . ($openSslErr !== '' ? " ($openSslErr)" : ''),
                ];
            }

            // Clé épinglée non acceptée : ne JAMAIS contourner l'épinglage, mais diagnostiquer la correspondance exacte des empreintes
            $diagServerKeyId = $serverEnvelopeKeyId;
            if ($diagServerKeyId === '') {
                $remoteInfo = $this->fetchCentralPublicKeyInfo();
                if (!empty($remoteInfo['keyId'])) {
                    $diagServerKeyId = $remoteInfo['keyId'];
                }
            }

            if ($diagServerKeyId !== '' && $diagServerKeyId !== $primaryKeyId) {
                return [
                    'ok' => false,
                    'step' => 'key_mismatch',
                    'localKeyId' => $primaryKeyId,
                    'serverKeyId' => $diagServerKeyId,
                    'message' => "Signature cryptographique centrale invalide : la clé publique épinglée localement (keyId: $primaryKeyId) ne correspond pas à la clé du serveur central (keyId: $diagServerKeyId). Mettez à jour CENTRAL_PUBLIC_KEY dans config/config.local.php.",
                ];
            }

            return [
                'ok' => false,
                'step' => 'verify_signature',
                'localKeyId' => $primaryKeyId,
                'serverKeyId' => $diagServerKeyId,
                'message' => "Signature cryptographique RSA-SHA256 rejetée avec la clé publique locale (keyId: $primaryKeyId).",
            ];
        }

        // Mode auto-découverte HTTPS uniquement lorsque aucune clé n'est épinglée dans config/config.local.php
        $cachedPub = $this->getConfiguredPublicKey();
        $cachedKeyId = $cachedPub !== '' ? self::computeKeyId($cachedPub) : '';
        if ($cachedPub !== '' && ($serverEnvelopeKeyId === '' || $cachedKeyId === $serverEnvelopeKeyId)) {
            $pubRes = @openssl_pkey_get_public($cachedPub);
            if ($pubRes !== false && @openssl_verify($canonical, $sig, $pubRes, OPENSSL_ALGO_SHA256) === 1) {
                return [
                    'ok' => true,
                    'step' => 'verified',
                    'keySource' => 'cached_https',
                    'localKeyId' => $cachedKeyId,
                    'serverKeyId' => $serverEnvelopeKeyId ?: $cachedKeyId,
                ];
            }
        }

        $remote = $this->fetchCentralPublicKeyInfo();
        if (empty($remote['ok']) || empty($remote['pem'])) {
            return [
                'ok' => false,
                'step' => 'fetch_public_key',
                'localKeyId' => $cachedKeyId,
                'serverKeyId' => $serverEnvelopeKeyId,
                'message' => 'Impossible de récupérer la clé publique RSA valide depuis /api/public-key du serveur central.',
            ];
        }

        $fetchedPem = $remote['pem'];
        $fetchedKeyId = $remote['keyId'];
        $pubRes = @openssl_pkey_get_public($fetchedPem);
        if ($pubRes === false) {
            return [
                'ok' => false,
                'step' => 'parse_public_key',
                'localKeyId' => $fetchedKeyId,
                'serverKeyId' => $serverEnvelopeKeyId ?: $fetchedKeyId,
                'message' => 'La clé publique retournée par /api/public-key est invalide.',
            ];
        }

        if (@openssl_verify($canonical, $sig, $pubRes, OPENSSL_ALGO_SHA256) === 1) {
            $this->runtimePublicKey = $fetchedPem;
            $fileData = $this->readInstallationFile() ?: [];
            $fileData['cachedPublicKey'] = $fetchedPem;
            $fileData['cachedKeyId'] = $fetchedKeyId;
            $this->writeInstallationFile($fileData);
            return [
                'ok' => true,
                'step' => 'verified',
                'keySource' => 'refreshed_https',
                'localKeyId' => $fetchedKeyId,
                'serverKeyId' => $fetchedKeyId,
            ];
        }

        return [
            'ok' => false,
            'step' => ($serverEnvelopeKeyId !== '' && $fetchedKeyId !== $serverEnvelopeKeyId) ? 'key_mismatch' : 'verify_signature',
            'localKeyId' => $fetchedKeyId,
            'serverKeyId' => $serverEnvelopeKeyId ?: $fetchedKeyId,
            'message' => "Signature cryptographique centrale invalide après rafraîchissement HTTPS de la clé publique (keyId local: $fetchedKeyId" . ($serverEnvelopeKeyId !== '' ? ", serveur: $serverEnvelopeKeyId" : '') . ').',
        ];
    }

    private function collectAgencyMetadata(): array
    {
        $agency = $this->pdo->query("SELECT name, phone, email FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
        $admin = $this->pdo->query("SELECT fullName, email FROM users WHERE role = 'admin' ORDER BY createdAt ASC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
        return [
            'agencyName' => trim((string)($agency['name'] ?? '')) ?: 'GESIMMO Pro',
            'managerName' => trim((string)($admin['fullName'] ?? '')),
            'email' => trim((string)($agency['email'] ?? '')) ?: trim((string)($admin['email'] ?? '')),
            'phone' => trim((string)($agency['phone'] ?? '')),
            'domainUrl' => $this->detectCurrentDomainUrl(),
            'serverFingerprint' => $this->buildServerFingerprint(),
            'appVersion' => (string)($this->config['APP_VERSION'] ?? '1.1.0'),
        ];
    }

    private function persistSignedResponse(array $state, array $payload, string $signature): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $expiresTs = !empty($payload['expiresAt']) ? self::parseUtcTimestamp((string)$payload['expiresAt']) : 0;
        $expiresAt = $expiresTs > 0 ? gmdate('Y-m-d H:i:s', $expiresTs) : null;
        $instStatus = (string)($payload['installationStatus'] ?? 'pending');
        $licStatus = (string)($payload['licenseStatus'] ?? 'pending_activation');
        $graceHours = max(1, (int)($payload['offlineGraceHours'] ?? 168));
        $graceTs = !empty($payload['offlineGraceUntil']) ? self::parseUtcTimestamp((string)$payload['offlineGraceUntil']) : 0;
        $graceUntil = ($licStatus === 'active' && $instStatus === 'active')
            ? gmdate('Y-m-d H:i:s', $graceTs > 0 ? $graceTs : (time() + ($graceHours * 3600)))
            : null;
        $modules = is_array($payload['modules'] ?? null) ? $payload['modules'] : self::defaultModulesMap('active');
        $support = is_array($payload['support'] ?? null) ? $payload['support'] : self::SUPPORT_DEFAULT;

        $this->pdo->prepare(
            "UPDATE agencyLicenseState
             SET registeredCentrally = 1, lastSyncAt = ?, lastVerifiedAt = ?, lastSyncError = NULL,
                 installationStatus = ?, licenseKey = ?, licenseStatus = ?, planName = ?,
                 expiresAt = ?, offlineGraceHours = ?, offlineGraceUntil = ?, suspensionReason = ?,
                 allowedModulesJson = ?, signedPayloadJson = ?, signedSignature = ?, supportJson = ?, updatedAt = ?
             WHERE id = 1"
        )->execute([
            $now,
            $now,
            $instStatus,
            (string)($payload['licenseKey'] ?? ''),
            $licStatus,
            (string)($payload['planName'] ?? ''),
            $expiresAt,
            $graceHours,
            $graceUntil,
            $payload['reason'] ?? null,
            json_encode($modules, JSON_UNESCAPED_UNICODE),
            json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            $signature,
            json_encode($support, JSON_UNESCAPED_UNICODE),
            $now,
        ]);
    }

    public function syncWithCentral(bool $force = false, string $eventType = 'verify'): array
    {
        $state = $this->ensureLocalStateRow();
        $interval = max(60, (int)($this->config['LICENSE_SYNC_INTERVAL_SECONDS'] ?? 900));
        $lastSyncTs = self::parseUtcTimestamp($state['lastSyncAt'] ?? null);

        if (!$force && $lastSyncTs > 0 && (time() - $lastSyncTs) < $interval && !empty($state['registeredCentrally'])) {
            return $this->evaluateStatus($state);
        }

        $meta = $this->collectAgencyMetadata();
        $nonce = bin2hex(random_bytes(8));

        try {
            if (empty($state['registeredCentrally'])) {
                $endpointUsed = 'register';
                $res = $this->httpCall('register', 'POST', array_merge($meta, [
                    'installationUuid' => $state['installationUuid'],
                    'apiToken' => $state['apiToken'],
                    'isExistingInstallation' => ($state['installKind'] === 'legacy'),
                    'nonce' => $nonce,
                ]));
            } else {
                $endpointUsed = ($eventType === 'heartbeat') ? 'heartbeat' : 'verify';
                $res = $this->httpCall($endpointUsed, 'POST', array_merge($meta, [
                    'installationUuid' => $state['installationUuid'],
                    'apiToken' => $state['apiToken'],
                    'nonce' => $nonce,
                ]), [
                    'X-Installation-Id' => $state['installationUuid'],
                    'X-Installation-Token' => $state['apiToken'],
                ]);
                if ($res['status'] === 404 && ($res['data']['code'] ?? '') === 'INSTALLATION_NOT_FOUND') {
                    $endpointUsed = 'register';
                    $res = $this->httpCall('register', 'POST', array_merge($meta, [
                        'installationUuid' => $state['installationUuid'],
                        'apiToken' => $state['apiToken'],
                        'isExistingInstallation' => ($state['installKind'] === 'legacy'),
                        'nonce' => $nonce,
                    ]));
                }
            }

            $data = $res['data'] ?? null;
            $status = (int)$res['status'];
            if (in_array($status, [200, 403], true) && is_array($data) && !empty($data['payload']) && !empty($data['signature'])) {
                $verifyResult = $this->verifyCentralSignatureDetailed(
                    $data['payload'],
                    (string)$data['signature'],
                    (string)$state['installationUuid'],
                    (string)($data['keyId'] ?? '')
                );
                if (empty($verifyResult['ok'])) {
                    error_log(sprintf(
                        'GESIMMO LICENSE CRYPTO FAILURE uuid=%s endpoint=%s http=%d step=%s localKeyId=%s serverKeyId=%s',
                        $state['installationUuid'],
                        $endpointUsed,
                        $status,
                        $verifyResult['step'] ?? 'unknown',
                        $verifyResult['localKeyId'] ?? '',
                        $verifyResult['serverKeyId'] ?? ''
                    ));
                    throw new RuntimeException('AUTH_ERROR: ' . ($verifyResult['message'] ?? 'Signature cryptographique centrale invalide ou clé publique incompatible.'));
                }
                if (($data['payload']['nonce'] ?? '') !== $nonce) {
                    error_log(sprintf(
                        'GESIMMO LICENSE NONCE MISMATCH uuid=%s endpoint=%s http=%d',
                        $state['installationUuid'],
                        $endpointUsed,
                        $status
                    ));
                    throw new RuntimeException('AUTH_ERROR: Jeton de vérification (nonce) invalide dans la réponse centrale.');
                }
                $this->persistSignedResponse($state, $data['payload'], (string)$data['signature']);
            } elseif (in_array($status, [400, 401, 403], true)) {
                $errMsg = is_array($data) && !empty($data['message'])
                    ? (string)$data['message']
                    : "Réponse non authentifiée ou refusée par le serveur central (HTTP $status).";
                error_log(sprintf(
                    'GESIMMO LICENSE AUTH REJECTED uuid=%s endpoint=%s http=%d code=%s',
                    $state['installationUuid'],
                    $endpointUsed,
                    $status,
                    is_array($data) ? (string)($data['code'] ?? '') : ''
                ));
                throw new RuntimeException('AUTH_ERROR: ' . $errMsg);
            } else {
                $errMsg = is_array($data) && !empty($data['message'])
                    ? (string)$data['message']
                    : "Serveur central temporairement indisponible (HTTP $status).";
                throw new RuntimeException($errMsg);
            }
        } catch (\Throwable $e) {
            $now = gmdate('Y-m-d H:i:s');
            $this->pdo->prepare("UPDATE agencyLicenseState SET lastSyncAt = ?, lastSyncError = ?, updatedAt = ? WHERE id = 1")
                ->execute([$now, substr($e->getMessage(), 0, 500), $now]);
        }

        $refreshed = $this->pdo->query("SELECT * FROM agencyLicenseState WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        $this->cachedPublicStatus = $this->evaluateStatus($refreshed);
        return $this->cachedPublicStatus;
    }

    public function transferWithToken(string $transferToken): array
    {
        $transferToken = trim($transferToken);
        if ($transferToken === '') {
            throw new InvalidArgumentException('Jeton de transfert requis.');
        }
        $state = $this->ensureLocalStateRow();
        $meta = $this->collectAgencyMetadata();
        $nonce = bin2hex(random_bytes(8));

        $res = $this->httpCall('transfer', 'POST', array_merge($meta, [
            'transferToken' => $transferToken,
            'installationUuid' => $state['installationUuid'],
            'apiToken' => $state['apiToken'],
            'nonce' => $nonce,
        ]));
        $data = $res['data'] ?? null;
        if ($res['status'] !== 200 || !is_array($data) || empty($data['payload']) || empty($data['signature'])) {
            throw new RuntimeException($data['message'] ?? 'Échec du transfert auprès du serveur central.');
        }
        $verifyResult = $this->verifyCentralSignatureDetailed(
            $data['payload'],
            (string)$data['signature'],
            (string)$state['installationUuid'],
            (string)($data['keyId'] ?? '')
        );
        if (empty($verifyResult['ok'])) {
            throw new RuntimeException($verifyResult['message'] ?? 'Signature du serveur central invalide après transfert.');
        }
        if (($data['payload']['nonce'] ?? '') !== $nonce) {
            throw new RuntimeException('Jeton de vérification (nonce) invalide après transfert.');
        }
        $this->persistSignedResponse($state, $data['payload'], (string)$data['signature']);
        $refreshed = $this->pdo->query("SELECT * FROM agencyLicenseState WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        $this->cachedPublicStatus = $this->evaluateStatus($refreshed);
        return $this->cachedPublicStatus;
    }

    public function getStatus(bool $forceSync = false, string $eventType = 'verify'): array
    {
        if (!$forceSync && $this->cachedPublicStatus !== null) {
            return $this->cachedPublicStatus;
        }
        return $this->syncWithCentral($forceSync, $eventType);
    }

    public function evaluateStatus(array $state): array
    {
        $now = time();
        $modules = json_decode((string)($state['allowedModulesJson'] ?? '{}'), true);
        if (!is_array($modules) || empty($modules)) {
            $modules = self::defaultModulesMap('active');
        }
        foreach (self::MODULE_CODES as $code) {
            if (!isset($modules[$code])) {
                $modules[$code] = 'active';
            }
        }

        $support = json_decode((string)($state['supportJson'] ?? '{}'), true);
        if (!is_array($support) || empty($support['company'])) {
            $support = self::SUPPORT_DEFAULT;
        }

        $instStatus = (string)($state['installationStatus'] ?? 'pending');
        $licStatus = (string)($state['licenseStatus'] ?? 'pending_activation');
        $isRegistered = !empty($state['registeredCentrally']);
        $isLegacy = ($state['installKind'] ?? 'new') === 'legacy';
        $transitionEndsTs = self::parseUtcTimestamp($state['transitionEndsAt'] ?? null);
        $inLegacyTransition = $isLegacy && $transitionEndsTs > $now && !$isRegistered;

        $expiresTs = self::parseUtcTimestamp($state['expiresAt'] ?? null);
        $graceUntilTs = self::parseUtcTimestamp($state['offlineGraceUntil'] ?? null);
        $lastVerifiedTs = self::parseUtcTimestamp($state['lastVerifiedAt'] ?? null);
        $rawSyncError = (string)($state['lastSyncError'] ?? '');
        $isAuthError = strpos($rawSyncError, 'AUTH_ERROR:') === 0;
        $syncError = $isAuthError ? trim(substr($rawSyncError, strlen('AUTH_ERROR:'))) : $rawSyncError;

        $blocked = false;
        $blockCode = null;
        $mode = 'online';
        $message = 'Licence active et vérifiée.';

        if ($isAuthError) {
            $blocked = true;
            $blockCode = 'LICENSE_INVALID_RESPONSE';
            $message = $syncError !== ''
                ? $syncError
                : 'Réponse centrale invalide ou installation non authentifiée.';
        } elseif ($inLegacyTransition) {
            $mode = 'legacy_transition';
            $daysLeft = max(1, (int)ceil(($transitionEndsTs - $now) / 86400));
            $message = "Période de transition installation existante active ($daysLeft jour(s) restant(s)).";
        } elseif ($instStatus === 'suspended' || $instStatus === 'revoked') {
            $blocked = true;
            $blockCode = 'INSTALLATION_SUSPENDED';
            $message = (string)($state['suspensionReason'] ?: 'Cette installation GESIMMO Pro a été suspendue par Alliance Informatique.');
        } elseif ($licStatus === 'suspended') {
            $blocked = true;
            $blockCode = 'LICENSE_SUSPENDED';
            $message = (string)($state['suspensionReason'] ?: 'La licence de cette installation est actuellement suspendue.');
        } elseif ($licStatus === 'expired' || ($expiresTs > 0 && $expiresTs <= $now && $licStatus === 'active')) {
            $blocked = true;
            $blockCode = 'LICENSE_EXPIRED';
            $message = 'La licence GESIMMO Pro est arrivée à expiration.';
        } elseif ($licStatus === 'pending_activation' || $instStatus === 'pending') {
            $blocked = true;
            $blockCode = 'LICENSE_PENDING_ACTIVATION';
            $message = $isRegistered
                ? "Installation enregistrée auprès d'Alliance Informatique, en attente d'activation de licence."
                : "Nouvelle installation en attente d'enregistrement et d'activation par Alliance Informatique.";
        } elseif ($licStatus === 'active' && $instStatus === 'active') {
            if ($syncError !== '') {
                if ($lastVerifiedTs > 0 && $graceUntilTs >= $now) {
                    $mode = 'offline_grace';
                    $hoursLeft = max(1, (int)ceil(($graceUntilTs - $now) / 3600));
                    $message = "Mode hors-ligne toléré ($hoursLeft h restante(s) sur les 7 jours de grâce).";
                } elseif ($isLegacy && $transitionEndsTs > $now) {
                    $mode = 'legacy_transition';
                    $message = "Serveur central temporairement injoignable (transition 30j en cours).";
                } else {
                    $blocked = true;
                    $blockCode = 'OFFLINE_GRACE_EXPIRED';
                    $message = 'La durée maximale de tolérance hors-ligne (7 jours) est dépassée. Une vérification en ligne est requise.';
                }
            }
        }

        return [
            'installationUuid' => (string)$state['installationUuid'],
            'installKind' => (string)$state['installKind'],
            'registeredCentrally' => $isRegistered,
            'installationStatus' => $instStatus,
            'licenseKey' => (string)($state['licenseKey'] ?? ''),
            'licenseStatus' => $licStatus,
            'planName' => (string)($state['planName'] ?? ''),
            'expiresAt' => $state['expiresAt'] ?? null,
            'transitionEndsAt' => $state['transitionEndsAt'] ?? null,
            'offlineGraceHours' => (int)($state['offlineGraceHours'] ?? 168),
            'offlineGraceUntil' => $state['offlineGraceUntil'] ?? null,
            'lastSyncAt' => $state['lastSyncAt'] ?? null,
            'lastVerifiedAt' => $state['lastVerifiedAt'] ?? null,
            'lastSyncError' => $syncError !== '' ? $syncError : null,
            'localKeyId' => $this->getActiveKeyId() ?: null,
            'mode' => $mode,
            'blocked' => $blocked,
            'blockCode' => $blockCode,
            'message' => $message,
            'modules' => $modules,
            'support' => $support,
            'appVersion' => (string)($this->config['APP_VERSION'] ?? '1.1.0'),
        ];
    }

    public function requireActiveInstallation(bool $forceSync = false): array
    {
        $status = $this->getStatus($forceSync, 'verify');
        if (!empty($status['blocked'])) {
            gesimmoJson(403, [
                'code' => $status['blockCode'] ?: 'LICENSE_BLOCKED',
                'message' => $status['message'],
                'licenseStatus' => $status,
            ]);
        }
        return $status;
    }

    public function isModuleActive(string $moduleCode, ?array $status = null): bool
    {
        $st = $status ?: $this->getStatus(false, 'verify');
        if (!empty($st['blocked'])) {
            return false;
        }
        return ($st['modules'][$moduleCode] ?? 'active') === 'active';
    }

    public function requireModule(string $moduleCode): void
    {
        $status = $this->requireActiveInstallation();
        if (!$this->isModuleActive($moduleCode, $status)) {
            gesimmoJson(403, [
                'code' => 'MODULE_SUSPENDED',
                'module' => $moduleCode,
                'message' => "Accès bloqué : ce module ($moduleCode) a été suspendu par Alliance Informatique. Vos données restent intégralement conservées.",
            ]);
        }
    }

    public function requireAnyModule(array $moduleCodes): void
    {
        $status = $this->requireActiveInstallation();
        foreach ($moduleCodes as $code) {
            if ($this->isModuleActive($code, $status)) {
                return;
            }
        }
        gesimmoJson(403, [
            'code' => 'MODULE_SUSPENDED',
            'modules' => $moduleCodes,
            'message' => 'Accès bloqué : les modules requis pour cette opération ont été suspendus par Alliance Informatique.',
        ]);
    }
}
