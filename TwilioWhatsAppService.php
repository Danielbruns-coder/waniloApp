<?php
/**
 * Service Twilio WhatsApp Business API pour GESIMMO Pro (PHP 8 / PDO / LWS)
 * - Chiffrement AES-256-GCM des identifiants confidentiels hors base de données (config/twilio.secrets.enc)
 * - Validation stricte des signatures Twilio (HMAC-SHA1 X-Twilio-Signature)
 * - File de lots atomique compatible hébergement mutualisé LWS (MySQL FOR UPDATE)
 * - Fenêtre 24h & contrôle d'approbation réelle des modèles Twilio Content API
 */

class TwilioWhatsAppService
{
    /** @var PDO */
    private $pdo;
    /** @var array */
    private $config;
    /** @var string */
    private $rootDir;
    /** @var string */
    private $configDir;
    /** @var string */
    private $encryptedSecretsFile;
    /** @var string */
    private $localKeyFile;

    private const OPT_OUT_KEYWORDS = ['STOP', 'STOPALL', 'UNSUBSCRIBE', 'CANCEL', 'END', 'QUIT', 'ARRET', 'ARRÊT'];
    private const OPT_IN_KEYWORDS = ['START', 'UNSTOP', 'YES', 'OUI'];
    private const MONTH_NAMES_FR = [
        'janvier', 'février', 'mars', 'avril', 'mai', 'juin',
        'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre'
    ];

    public function __construct(PDO $pdo, array $config, string $rootDir)
    {
        $this->pdo = $pdo;
        $this->config = $config;
        $this->rootDir = rtrim($rootDir, '/\\');
        $this->configDir = $this->rootDir . '/config';
        $this->encryptedSecretsFile = $this->configDir . '/twilio.secrets.enc';
        $this->localKeyFile = $this->configDir . '/.twilio.key';
    }

    private function getTwilioApiBase(): string
    {
        $env = getenv('TWILIO_API_BASE_URL');
        return rtrim($env ?: 'https://api.twilio.com', '/');
    }

    private function getTwilioContentBase(): string
    {
        $env = getenv('TWILIO_CONTENT_BASE_URL');
        return rtrim($env ?: 'https://content.twilio.com', '/');
    }

    private function getTwilioMessagingBase(): string
    {
        $env = getenv('TWILIO_MESSAGING_BASE_URL');
        return rtrim($env ?: 'https://messaging.twilio.com', '/');
    }

    private function ensureEncryptionKey(): string
    {
        $envKey = trim((string)($this->config['TWILIO_CONFIG_ENCRYPTION_KEY'] ?? ''));
        if ($envKey !== '') {
            return hash('sha256', $envKey, true);
        }
        if (!is_dir($this->configDir)) {
            @mkdir($this->configDir, 0750, true);
        }
        if (is_file($this->localKeyFile)) {
            $hex = trim((string)@file_get_contents($this->localKeyFile));
            if (preg_match('/^[0-9a-fA-F]{64}$/', $hex)) {
                return hex2bin($hex);
            }
        }
        $raw = random_bytes(32);
        @file_put_contents($this->localKeyFile, bin2hex($raw));
        @chmod($this->localKeyFile, 0600);
        return $raw;
    }

    private function readEncryptedSecretsFile(): ?array
    {
        if (!is_file($this->encryptedSecretsFile)) {
            return null;
        }
        $rawJson = @file_get_contents($this->encryptedSecretsFile);
        $raw = $rawJson ? json_decode($rawJson, true) : null;
        if (!is_array($raw) || empty($raw['iv']) || empty($raw['tag']) || empty($raw['data'])) {
            return null;
        }
        $key = $this->ensureEncryptionKey();
        $iv = base64_decode($raw['iv'], true);
        $tag = base64_decode($raw['tag'], true);
        $ciphertext = base64_decode($raw['data'], true);
        if ($iv === false || $tag === false || $ciphertext === false) {
            return null;
        }
        $plain = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plain === false) {
            return null;
        }
        $parsed = json_decode($plain, true);
        if (!is_array($parsed)) {
            return null;
        }
        return [
            'accountSid' => trim((string)($parsed['accountSid'] ?? '')),
            'authToken' => trim((string)($parsed['authToken'] ?? '')),
        ];
    }

    public function saveEncryptedSecrets(string $accountSid, string $authToken): void
    {
        $key = $this->ensureEncryptionKey();
        $iv = random_bytes(12);
        $tag = '';
        $payload = json_encode([
            'accountSid' => trim($accountSid),
            'authToken' => trim($authToken),
            'updatedAt' => date('c'),
        ]);
        $ciphertext = openssl_encrypt($payload, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        if ($ciphertext === false) {
            throw new Exception('Impossible de chiffrer les identifiants Twilio côté serveur.');
        }
        @file_put_contents(
            $this->encryptedSecretsFile,
            json_encode([
                'alg' => 'aes-256-gcm',
                'iv' => base64_encode($iv),
                'tag' => base64_encode($tag),
                'data' => base64_encode($ciphertext),
            ])
        );
        @chmod($this->encryptedSecretsFile, 0600);
    }

    public function getSecrets(): array
    {
        $envSid = trim((string)($this->config['TWILIO_ACCOUNT_SID'] ?? ''));
        $envToken = trim((string)($this->config['TWILIO_AUTH_TOKEN'] ?? ''));
        if ($envSid !== '' && $envToken !== '') {
            return ['accountSid' => $envSid, 'authToken' => $envToken, 'source' => 'env'];
        }
        $stored = $this->readEncryptedSecretsFile();
        if ($stored && ($stored['accountSid'] !== '' || $stored['authToken'] !== '')) {
            return [
                'accountSid' => $envSid !== '' ? $envSid : $stored['accountSid'],
                'authToken' => $envToken !== '' ? $envToken : $stored['authToken'],
                'source' => ($envSid !== '' || $envToken !== '') ? 'env' : 'encrypted_store',
            ];
        }
        if ($envSid !== '' || $envToken !== '') {
            return ['accountSid' => $envSid, 'authToken' => $envToken, 'source' => 'env'];
        }
        return ['accountSid' => '', 'authToken' => '', 'source' => 'none'];
    }

    public function maskSecret(string $val, int $visibleTail = 4): string
    {
        $clean = trim($val);
        if ($clean === '') return '';
        if (strlen($clean) <= $visibleTail + 2) return '••••••••';
        $prefix = substr($clean, 0, 2) === 'AC' ? substr($clean, 0, 4) : '';
        return $prefix . '••••••••' . substr($clean, -$visibleTail);
    }

    private function getSettingsRow(): array
    {
        $row = $this->pdo->query("SELECT * FROM whatsappSettings WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        if (!$row) {
            $this->pdo->exec("INSERT IGNORE INTO whatsappSettings (id, connectionStatus, senderValidationStatus, inboundWebhookEnabled, pricingConfigured, pricingCurrency) VALUES (1, 'not_configured', 'unverified', 1, 0, 'FCFA')");
            $row = $this->pdo->query("SELECT * FROM whatsappSettings WHERE id = 1 LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
        }
        return $row;
    }

    private function getAgencyRow(): array
    {
        return $this->pdo->query("SELECT * FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
    }

    public function getBaseUrlHint(): string
    {
        $https = gesimmoIsHttps();
        $proto = $https ? 'https' : 'http';
        $host = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? ($_SERVER['HTTP_HOST'] ?? '');
        $host = trim(explode(',', (string)$host)[0]);
        return $host !== '' ? ($proto . '://' . $host) : '';
    }

    public function getPublicConfig(): array
    {
        $s = $this->getSettingsRow();
        $agency = $this->getAgencyRow();
        $secrets = $this->getSecrets();
        $envFrom = trim((string)($this->config['TWILIO_WHATSAPP_FROM'] ?? ''));
        $envCb = trim((string)($this->config['TWILIO_STATUS_CALLBACK_URL'] ?? ''));
        $baseUrl = $this->getBaseUrlHint();

        $whatsappFrom = $envFrom !== '' ? $envFrom : (string)($s['whatsappFrom'] ?? '');
        $statusCallbackUrl = $envCb !== ''
            ? $envCb
            : ((string)($s['statusCallbackUrl'] ?? '') ?: ($baseUrl !== '' ? $baseUrl . '/api/webhooks/twilio/status' : ''));
        $inboundCallbackUrl = (string)($s['inboundCallbackUrl'] ?? '')
            ?: ($baseUrl !== '' ? $baseUrl . '/api/webhooks/twilio/inbound' : '');

        $configured = ($secrets['accountSid'] !== '' && $secrets['authToken'] !== '' && $whatsappFrom !== '');
        $connStatus = (string)($s['connectionStatus'] ?? 'not_configured');
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '') {
            $connStatus = 'not_configured';
        } elseif ($connStatus === 'not_configured') {
            $connStatus = 'pending_validation';
        }

        return [
            'configured' => $configured,
            'source' => $secrets['source'],
            'hasAccountSid' => $secrets['accountSid'] !== '',
            'accountSidMasked' => $this->maskSecret($secrets['accountSid'], 4),
            'hasAuthToken' => $secrets['authToken'] !== '',
            'authTokenMasked' => $secrets['authToken'] !== '' ? $this->maskSecret($secrets['authToken'], 4) : '',
            'whatsappFrom' => $whatsappFrom,
            'statusCallbackUrl' => $statusCallbackUrl,
            'inboundCallbackUrl' => $inboundCallbackUrl,
            'connectionStatus' => $connStatus,
            'senderValidationStatus' => (string)($s['senderValidationStatus'] ?? 'unverified'),
            'lastError' => $s['lastError'] ?? null,
            'lastTestedAt' => $s['lastTestedAt'] ?? null,
            'inboundWebhookEnabled' => !empty($s['inboundWebhookEnabled']),
            'pricingConfigured' => !empty($s['pricingConfigured']),
            'twilioUnitFee' => $s['twilioUnitFee'] !== null ? (float)$s['twilioUnitFee'] : null,
            'metaTemplateUnitFee' => $s['metaTemplateUnitFee'] !== null ? (float)$s['metaTemplateUnitFee'] : null,
            'extraUnitFee' => $s['extraUnitFee'] !== null ? (float)$s['extraUnitFee'] : null,
            'pricingCurrency' => (string)($s['pricingCurrency'] ?: ($agency['currency'] ?? 'FCFA')),
            'updatedAt' => $s['updatedAt'] ?? null,
        ];
    }

    public function saveConfig(array $body): array
    {
        $s = $this->getSettingsRow();
        $secrets = $this->getSecrets();

        $incomingSid = isset($body['accountSid']) && is_string($body['accountSid']) ? trim($body['accountSid']) : '';
        $incomingToken = isset($body['authToken']) && is_string($body['authToken']) ? trim($body['authToken']) : '';
        $nextSid = $incomingSid !== '' ? $incomingSid : $secrets['accountSid'];
        $nextToken = $incomingToken !== '' ? $incomingToken : $secrets['authToken'];

        if ($incomingSid !== '' && !preg_match('/^AC[0-9a-fA-F]{16,}$/', $incomingSid)) {
            gesimmoJson(400, ['message' => 'Format Account SID Twilio invalide (attendu : AC...).']);
        }
        if ($incomingSid !== '' || $incomingToken !== '') {
            $this->saveEncryptedSecrets($nextSid, $nextToken);
        }

        $whatsappFrom = (string)($s['whatsappFrom'] ?? '');
        if (array_key_exists('whatsappFrom', $body)) {
            $fromClean = trim((string)$body['whatsappFrom']);
            if ($fromClean !== '') {
                $norm = $this->normalizePhoneE164($fromClean);
                if (!$norm['valid']) {
                    gesimmoJson(400, ['message' => $norm['reason'] ?? 'Numéro WhatsApp Twilio expéditeur invalide.']);
                }
                $whatsappFrom = $norm['e164'];
            } else {
                $whatsappFrom = '';
            }
        }

        $statusCb = (string)($s['statusCallbackUrl'] ?? '');
        if (array_key_exists('statusCallbackUrl', $body)) {
            $cb = trim((string)$body['statusCallbackUrl']);
            if ($cb !== '' && !preg_match('/^https?:\/\//i', $cb)) {
                gesimmoJson(400, ['message' => 'URL de callback de statut invalide (http:// ou https:// requis).']);
            }
            $statusCb = $cb;
        }

        $inboundCb = (string)($s['inboundCallbackUrl'] ?? '');
        if (array_key_exists('inboundCallbackUrl', $body)) {
            $cbIn = trim((string)$body['inboundCallbackUrl']);
            if ($cbIn !== '' && !preg_match('/^https?:\/\//i', $cbIn)) {
                gesimmoJson(400, ['message' => 'URL de callback entrant invalide (http:// ou https:// requis).']);
            }
            $inboundCb = $cbIn;
        }

        $inboundEnabled = array_key_exists('inboundWebhookEnabled', $body) ? (!empty($body['inboundWebhookEnabled']) ? 1 : 0) : (!empty($s['inboundWebhookEnabled']) ? 1 : 0);
        $pricingConfigured = array_key_exists('pricingConfigured', $body) ? (!empty($body['pricingConfigured']) ? 1 : 0) : (!empty($s['pricingConfigured']) ? 1 : 0);

        $twilioUnitFee = $s['twilioUnitFee'];
        $metaUnitFee = $s['metaTemplateUnitFee'];
        $extraUnitFee = $s['extraUnitFee'];
        if ($pricingConfigured) {
            $twilioUnitFee = isset($body['twilioUnitFee']) && $body['twilioUnitFee'] !== '' ? (float)$body['twilioUnitFee'] : (float)($s['twilioUnitFee'] ?? 0);
            $metaUnitFee = isset($body['metaTemplateUnitFee']) && $body['metaTemplateUnitFee'] !== '' ? (float)$body['metaTemplateUnitFee'] : (float)($s['metaTemplateUnitFee'] ?? 0);
            $extraUnitFee = isset($body['extraUnitFee']) && $body['extraUnitFee'] !== '' ? (float)$body['extraUnitFee'] : (float)($s['extraUnitFee'] ?? 0);
            if ($twilioUnitFee < 0 || $metaUnitFee < 0 || $extraUnitFee < 0) {
                gesimmoJson(400, ['message' => 'Les tarifs unitaires doivent être positifs ou nuls.']);
            }
        } elseif (array_key_exists('pricingConfigured', $body) && !$pricingConfigured) {
            $twilioUnitFee = null;
            $metaUnitFee = null;
            $extraUnitFee = null;
        }

        $agency = $this->getAgencyRow();
        $pricingCurrency = array_key_exists('pricingCurrency', $body)
            ? (trim((string)$body['pricingCurrency']) ?: ($agency['currency'] ?? 'FCFA'))
            : (string)($s['pricingCurrency'] ?: ($agency['currency'] ?? 'FCFA'));

        $connStatus = (string)($s['connectionStatus'] ?? 'not_configured');
        $senderStatus = (string)($s['senderValidationStatus'] ?? 'unverified');
        $lastError = $s['lastError'] ?? null;
        if ($incomingSid !== '' || $incomingToken !== '' || array_key_exists('whatsappFrom', $body)) {
            $envFrom = trim((string)($this->config['TWILIO_WHATSAPP_FROM'] ?? ''));
            $hasAll = ($nextSid !== '' && $nextToken !== '' && ($envFrom !== '' || $whatsappFrom !== ''));
            $connStatus = $hasAll ? 'pending_validation' : 'not_configured';
            $senderStatus = 'unverified';
            $lastError = null;
        }

        $nowSql = date('Y-m-d H:i:s');
        $st = $this->pdo->prepare("UPDATE whatsappSettings SET whatsappFrom=?, statusCallbackUrl=?, inboundCallbackUrl=?, connectionStatus=?, senderValidationStatus=?, lastError=?, inboundWebhookEnabled=?, pricingConfigured=?, twilioUnitFee=?, metaTemplateUnitFee=?, extraUnitFee=?, pricingCurrency=?, updatedAt=? WHERE id=1");
        $st->execute([
            $whatsappFrom, $statusCb, $inboundCb, $connStatus, $senderStatus, $lastError,
            $inboundEnabled, $pricingConfigured, $twilioUnitFee, $metaUnitFee, $extraUnitFee, $pricingCurrency, $nowSql
        ]);

        return $this->getPublicConfig();
    }

    public function normalizePhoneE164(string $raw, string $defaultPrefix = ''): array
    {
        $cleaned = trim((string)preg_replace('/^whatsapp:/i', '', trim($raw)));
        if ($cleaned === '') {
            return ['valid' => false, 'e164' => '', 'reason' => 'Numéro absent'];
        }
        $hasPlus = substr($cleaned, 0, 1) === '+';
        $digits = preg_replace('/[^\d]/', '', $cleaned);
        if (!$digits) {
            return ['valid' => false, 'e164' => '', 'reason' => 'Numéro invalide'];
        }

        if ($hasPlus) {
            $candidate = '+' . $digits;
        } elseif (substr($cleaned, 0, 2) === '00') {
            $candidate = '+' . substr($digits, 2);
        } elseif ($defaultPrefix !== '') {
            $prefixDigits = preg_replace('/[^\d]/', '', $defaultPrefix);
            if ($prefixDigits !== '') {
                $candidate = (strpos($digits, $prefixDigits) === 0 && strlen($digits) > strlen($prefixDigits) + 5)
                    ? '+' . $digits
                    : '+' . $prefixDigits . $digits;
            } else {
                $candidate = '+' . $digits;
            }
        } else {
            return [
                'valid' => false,
                'e164' => '',
                'reason' => "Indicatif pays manquant (utilisez le format international +... ou configurez l'indicatif agence)",
            ];
        }

        if (!preg_match('/^\+[1-9]\d{7,14}$/', $candidate)) {
            return [
                'valid' => false,
                'e164' => '',
                'reason' => "Numéro WhatsApp invalide ($candidate) : format E.164 international requis",
            ];
        }
        return ['valid' => true, 'e164' => $candidate];
    }

    private function formatWhatsAppAddress(string $e164): string
    {
        $clean = trim((string)preg_replace('/^whatsapp:/i', '', $e164));
        return $clean !== '' ? 'whatsapp:' . $clean : '';
    }

    private function callTwilioJson(string $url, array $secrets, string $method = 'GET', ?array $formParams = null): array
    {
        $ch = curl_init($url);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_USERPWD, $secrets['accountSid'] . ':' . $secrets['authToken']);
        curl_setopt($ch, CURLOPT_TIMEOUT, 15);
        curl_setopt($ch, CURLOPT_HTTPHEADER, ['Accept: application/json']);
        if ($method === 'POST') {
            curl_setopt($ch, CURLOPT_POST, 1);
            curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($formParams ?? []));
        }
        $body = curl_exec($ch);
        $errno = curl_errno($ch);
        $err = curl_error($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($errno !== 0) {
            return ['ok' => false, 'status' => 502, 'data' => null, 'errorMessage' => 'Erreur réseau Twilio : ' . $err];
        }
        $data = is_string($body) && $body !== '' ? json_decode($body, true) : null;
        if ($status < 200 || $status >= 300) {
            $msg = is_array($data) ? ($data['message'] ?? ($data['detail'] ?? "Erreur API Twilio ($status)")) : "Erreur API Twilio ($status)";
            return ['ok' => false, 'status' => $status, 'data' => $data, 'errorMessage' => $msg];
        }
        return ['ok' => true, 'status' => $status, 'data' => $data];
    }

    public function testConnection(array $override = []): array
    {
        $s = $this->getSettingsRow();
        $secrets = $this->getSecrets();
        $accountSid = trim((string)($override['accountSid'] ?? '')) ?: $secrets['accountSid'];
        $authToken = trim((string)($override['authToken'] ?? '')) ?: $secrets['authToken'];
        $whatsappFrom = trim((string)($override['whatsappFrom'] ?? ''))
            ?: (trim((string)($this->config['TWILIO_WHATSAPP_FROM'] ?? '')) ?: (string)($s['whatsappFrom'] ?? ''));

        $nowSql = date('Y-m-d H:i:s');
        if ($accountSid === '' || $authToken === '') {
            $this->pdo->prepare("UPDATE whatsappSettings SET connectionStatus='not_configured', lastError=?, lastTestedAt=? WHERE id=1")
                ->execute(['Account SID ou Auth Token manquant.', $nowSql]);
            return [
                'ok' => false,
                'connectionStatus' => 'not_configured',
                'senderValidationStatus' => $s['senderValidationStatus'] ?? 'unverified',
                'message' => 'Veuillez renseigner Twilio Account SID et Auth Token avant de tester.',
                'config' => $this->getPublicConfig(),
            ];
        }

        $url = $this->getTwilioApiBase() . '/2010-04-01/Accounts/' . rawurlencode($accountSid) . '.json';
        $res = $this->callTwilioJson($url, ['accountSid' => $accountSid, 'authToken' => $authToken]);
        if (!$res['ok']) {
            $err = $res['errorMessage'] ?? 'Authentification Twilio refusée.';
            $this->pdo->prepare("UPDATE whatsappSettings SET connectionStatus='error', lastError=?, lastTestedAt=? WHERE id=1")
                ->execute([$err, $nowSql]);
            return [
                'ok' => false,
                'connectionStatus' => 'error',
                'senderValidationStatus' => $s['senderValidationStatus'] ?? 'unverified',
                'message' => $err,
                'config' => $this->getPublicConfig(),
            ];
        }

        $accStatus = strtolower((string)($res['data']['status'] ?? ''));
        if ($accStatus !== '' && $accStatus !== 'active') {
            $err = "Compte Twilio non actif (statut : $accStatus).";
            $this->pdo->prepare("UPDATE whatsappSettings SET connectionStatus='error', lastError=?, lastTestedAt=? WHERE id=1")
                ->execute([$err, $nowSql]);
            return [
                'ok' => false,
                'connectionStatus' => 'error',
                'senderValidationStatus' => $s['senderValidationStatus'] ?? 'unverified',
                'message' => $err,
                'config' => $this->getPublicConfig(),
            ];
        }

        $normFrom = $this->normalizePhoneE164($whatsappFrom);
        if (!$normFrom['valid']) {
            $this->pdo->prepare("UPDATE whatsappSettings SET connectionStatus='pending_validation', senderValidationStatus='unverified', lastError=?, lastTestedAt=? WHERE id=1")
                ->execute(['Numéro WhatsApp Twilio expéditeur absent ou invalide.', $nowSql]);
            return [
                'ok' => true,
                'connectionStatus' => 'pending_validation',
                'senderValidationStatus' => 'unverified',
                'accountFriendlyName' => $res['data']['friendly_name'] ?? '',
                'message' => 'Identifiants Twilio valides, mais le numéro WhatsApp expéditeur reste à configurer.',
                'config' => $this->getPublicConfig(),
            ];
        }

        $senderStatus = 'verified';
        $sendersUrl = $this->getTwilioMessagingBase() . '/v1/Channels/Senders?Channel=whatsapp';
        $sendersRes = $this->callTwilioJson($sendersUrl, ['accountSid' => $accountSid, 'authToken' => $authToken]);
        if ($sendersRes['ok'] && isset($sendersRes['data']['senders']) && is_array($sendersRes['data']['senders'])) {
            $expectedWa = strtolower('whatsapp:' . $normFrom['e164']);
            $matched = null;
            foreach ($sendersRes['data']['senders'] as $snd) {
                $sidStr = strtolower((string)($snd['sender_id'] ?? ''));
                if ($sidStr === $expectedWa || strpos($sidStr, $normFrom['e164']) !== false) {
                    $matched = $snd;
                    break;
                }
            }
            if ($matched) {
                $st = strtoupper((string)($matched['status'] ?? ''));
                if (in_array($st, ['ONLINE', 'ACTIVE', 'VERIFIED', 'APPROVED'], true)) {
                    $senderStatus = 'verified';
                } elseif (in_array($st, ['OFFLINE', 'FAILED', 'REJECTED'], true)) {
                    $senderStatus = 'rejected';
                } else {
                    $senderStatus = 'pending_validation';
                }
            } else {
                $senderStatus = count($sendersRes['data']['senders']) === 0 ? 'verified' : 'pending_validation';
            }
        }

        $connStatus = $senderStatus === 'verified' ? 'operational' : ($senderStatus === 'rejected' ? 'error' : 'pending_validation');
        $lastErr = $senderStatus === 'rejected' ? 'Numéro WhatsApp expéditeur rejeté par Twilio.' : null;
        $this->pdo->prepare("UPDATE whatsappSettings SET connectionStatus=?, senderValidationStatus=?, lastError=?, lastTestedAt=? WHERE id=1")
            ->execute([$connStatus, $senderStatus, $lastErr, $nowSql]);

        return [
            'ok' => $senderStatus !== 'rejected',
            'connectionStatus' => $connStatus,
            'senderValidationStatus' => $senderStatus,
            'accountFriendlyName' => $res['data']['friendly_name'] ?? '',
            'message' => $senderStatus === 'verified'
                ? 'Connexion Twilio WhatsApp Business API opérationnelle.'
                : 'Connexion Twilio authentifiée, validation de l\'expéditeur en attente.',
            'config' => $this->getPublicConfig(),
        ];
    }

    public function getConversationWindowInfo(string $tenantId): array
    {
        $st = $this->pdo->prepare("SELECT lastInboundAt FROM whatsappConversations WHERE tenantId = ? LIMIT 1");
        $st->execute([$tenantId]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if (!$row || empty($row['lastInboundAt'])) {
            return ['hasActive24hWindow' => false, 'windowExpiresAt' => null];
        }
        $ts = strtotime((string)$row['lastInboundAt']);
        if ($ts === false) {
            return ['hasActive24hWindow' => false, 'windowExpiresAt' => null];
        }
        $exp = $ts + 86400;
        return [
            'hasActive24hWindow' => $exp > time(),
            'windowExpiresAt' => date('c', $exp),
        ];
    }

    private function getTargetPeriod(?string $requestedPeriod): string
    {
        if ($requestedPeriod && preg_match('/^\d{4}-\d{2}$/', $requestedPeriod)) {
            return $requestedPeriod;
        }
        $row = $this->pdo->query("SELECT targetPeriod FROM sessions WHERE status = 'open' ORDER BY targetPeriod DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        if ($row && preg_match('/^\d{4}-\d{2}$/', (string)$row['targetPeriod'])) {
            return (string)$row['targetPeriod'];
        }
        return date('Y-m');
    }

    private function countMonthDiffInclusive(string $startYm, string $endYm): int
    {
        if (!preg_match('/^\d{4}-\d{2}$/', $startYm) || !preg_match('/^\d{4}-\d{2}$/', $endYm)) {
            return 1;
        }
        [$sy, $sm] = array_map('intval', explode('-', $startYm));
        [$ey, $em] = array_map('intval', explode('-', $endYm));
        return ($ey - $sy) * 12 + ($em - $sm) + 1;
    }

    private function computeTenantBalance(array $tenant, array $payments, string $targetPeriod): array
    {
        $rent = (float)($tenant['rentAmount'] ?? 0);
        $periodPaid = 0.0;
        foreach ($payments as $p) {
            if ($p['tenantId'] === $tenant['id'] && $p['period'] === $targetPeriod) {
                $periodPaid += (float)($p['rentPaid'] ?? 0);
            }
        }
        $lastPaid = (string)($tenant['lastPaidMonth'] ?? '');
        $monthsUnpaid = 0;
        if (preg_match('/^\d{4}-\d{2}$/', $lastPaid)) {
            if ($lastPaid < $targetPeriod) {
                $diff = $this->countMonthDiffInclusive($lastPaid, $targetPeriod) - 1;
                $monthsUnpaid = max(0, min($diff, 24));
            }
        } else {
            $startYm = substr((string)($tenant['startDate'] ?? ''), 0, 7);
            if (preg_match('/^\d{4}-\d{2}$/', $startYm) && $startYm <= $targetPeriod) {
                $monthsUnpaid = max(1, min($this->countMonthDiffInclusive($startYm, $targetPeriod), 24));
            } else {
                $monthsUnpaid = 1;
            }
        }

        $unpaid = max(0.0, $monthsUnpaid * $rent - $periodPaid);
        if ($monthsUnpaid === 0 && $periodPaid > 0 && $periodPaid < $rent && $lastPaid === $targetPeriod) {
            $unpaid = max(0.0, $rent - $periodPaid);
        }

        return [
            'isUnpaid' => $unpaid > 0,
            'unpaidAmount' => $unpaid,
            'dueDateIso' => $targetPeriod . '-05',
        ];
    }

    private function formatFrenchMonth(string $ym): string
    {
        if (!preg_match('/^\d{4}-\d{2}$/', $ym)) return $ym;
        [$y, $m] = array_map('intval', explode('-', $ym));
        $label = self::MONTH_NAMES_FR[$m - 1] ?? $ym;
        return "$label $y";
    }

    private function formatAmount(float $amount, string $currency): string
    {
        return trim(number_format(round($amount), 0, ',', ' ') . ' ' . $currency);
    }

    public function buildTenantVariables(array $tenant, ?array $prop, ?array $owner, array $agency, array $payments, string $targetPeriod): array
    {
        $currency = trim((string)($agency['currency'] ?? 'FCFA')) ?: 'FCFA';
        $bal = $this->computeTenantBalance($tenant, $payments, $targetPeriod);
        $rawPhone = trim((string)($tenant['whatsappPhone'] ?: ($tenant['phone'] ?? '')));
        $norm = $this->normalizePhoneE164($rawPhone, (string)($agency['phonePrefix'] ?? ''));

        $bienLabel = $prop ? ($prop['name'] . (!empty($tenant['roomNumber']) ? " ({$tenant['roomNumber']})" : '')) : 'Bien non renseigné';
        $ownerLabel = $owner ? trim($owner['firstName'] . ' ' . $owner['lastName']) : 'Propriétaire';

        return [
            'prenom' => trim((string)($tenant['firstName'] ?? '')),
            'nom' => trim((string)($tenant['lastName'] ?? '')),
            'telephone' => $norm['valid'] ? $norm['e164'] : $rawPhone,
            'bien' => $bienLabel,
            'proprietaire' => $ownerLabel,
            'montant_loyer' => $this->formatAmount((float)($tenant['rentAmount'] ?? 0), $currency),
            'montant_impaye' => $this->formatAmount($bal['unpaidAmount'], $currency),
            'date_echeance' => date('d/m/Y', strtotime($bal['dueDateIso'])),
            'mois_concerne' => $this->formatFrenchMonth($targetPeriod),
            'agence' => trim((string)($agency['name'] ?? 'GESIMMO Pro')),
        ];
    }

    public function renderMessageTemplate(string $templateBody, array $vars): string
    {
        return (string)preg_replace_callback('/\{([a-z0-9_]+)\}/i', function ($m) use ($vars) {
            $k = strtolower($m[1]);
            return array_key_exists($k, $vars) ? $vars[$k] : $m[0];
        }, $templateBody);
    }

    public function buildContentVariablesMap(array $variablesMapping, array $vars): array
    {
        $out = [];
        foreach (array_values($variablesMapping) as $idx => $varName) {
            $cleanKey = strtolower(trim(str_replace(['{', '}'], '', (string)$varName)));
            $out[(string)($idx + 1)] = $vars[$cleanKey] ?? '';
        }
        return $out;
    }

    public function computeCostEstimate(int $recipientCount, bool $isTemplate): array
    {
        $s = $this->getSettingsRow();
        $agency = $this->getAgencyRow();
        $currency = (string)($s['pricingCurrency'] ?: ($agency['currency'] ?? 'FCFA'));
        if (empty($s['pricingConfigured'])) {
            return [
                'pricingConfigured' => false,
                'currency' => $currency,
                'recipientCount' => $recipientCount,
                'twilioUnitFee' => null,
                'metaTemplateUnitFee' => null,
                'extraUnitFee' => null,
                'twilioCost' => null,
                'metaCost' => null,
                'extraCost' => null,
                'totalCost' => null,
            ];
        }
        $twilioUnit = (float)($s['twilioUnitFee'] ?? 0);
        $metaUnit = $isTemplate ? (float)($s['metaTemplateUnitFee'] ?? 0) : 0.0;
        $extraUnit = (float)($s['extraUnitFee'] ?? 0);

        $twilioCost = round($twilioUnit * $recipientCount, 2);
        $metaCost = round($metaUnit * $recipientCount, 2);
        $extraCost = round($extraUnit * $recipientCount, 2);
        $totalCost = round($twilioCost + $metaCost + $extraCost, 2);

        return [
            'pricingConfigured' => true,
            'currency' => $currency,
            'recipientCount' => $recipientCount,
            'twilioUnitFee' => $twilioUnit,
            'metaTemplateUnitFee' => $metaUnit,
            'extraUnitFee' => $extraUnit,
            'twilioCost' => $twilioCost,
            'metaCost' => $metaCost,
            'extraCost' => $extraCost,
            'totalCost' => $totalCost,
        ];
    }

    public function selectAndPreviewRecipients(array $params): array
    {
        $agency = $this->getAgencyRow();
        $filter = $params['selectionFilter'] ?? [];
        $selectionMode = (string)($params['selectionMode'] ?? 'all_valid');
        $messageMode = ($params['messageMode'] ?? 'template') === 'freeform' ? 'freeform' : 'template';
        $templateText = (string)($params['messageTemplate'] ?? '');
        $targetPeriod = $this->getTargetPeriod($filter['targetPeriod'] ?? null);
        $dueDays = (int)($filter['dueDays'] ?? ($agency['reminderDaysBefore'] ?? 3));
        $manualExcluded = array_flip(is_array($filter['excludedTenantIds'] ?? null) ? $filter['excludedTenantIds'] : []);
        $manualSelected = array_flip(is_array($filter['tenantIds'] ?? null) ? $filter['tenantIds'] : []);

        $tenants = $this->pdo->query("SELECT * FROM tenants WHERE (status IS NULL OR status != 'Sorti') AND (deletedFromRecovery IS NULL OR deletedFromRecovery = 0) AND (roomStatus IS NULL OR roomStatus != 'Vide')")->fetchAll(PDO::FETCH_ASSOC);
        $propsArr = $this->pdo->query("SELECT * FROM properties")->fetchAll(PDO::FETCH_ASSOC);
        $ownersArr = $this->pdo->query("SELECT * FROM owners")->fetchAll(PDO::FETCH_ASSOC);
        $paymentsArr = $this->pdo->query("SELECT tenantId, period, rentPaid FROM payments WHERE period != 'Caution / Dépôt de garantie'")->fetchAll(PDO::FETCH_ASSOC);

        $propsById = [];
        foreach ($propsArr as $p) $propsById[$p['id']] = $p;
        $ownersById = [];
        foreach ($ownersArr as $o) $ownersById[$o['id']] = $o;

        $todayMidnight = strtotime(date('Y-m-d 00:00:00'));

        $matched = [];
        foreach ($tenants as $t) {
            $prop = $propsById[$t['propertyId']] ?? null;
            $bal = $this->computeTenantBalance($t, $paymentsArr, $targetPeriod);
            $dueTs = strtotime($bal['dueDateIso'] . ' 00:00:00');
            $diffDays = (int)ceil(($dueTs - $todayMidnight) / 86400);

            $ok = false;
            switch ($selectionMode) {
                case 'all_valid': $ok = true; break;
                case 'by_owner': $ok = !empty($filter['ownerId']) && $prop && $prop['ownerId'] === $filter['ownerId']; break;
                case 'by_property': $ok = !empty($filter['propertyId']) && $t['propertyId'] === $filter['propertyId']; break;
                case 'unpaid': $ok = $bal['isUnpaid']; break;
                case 'due_soon': $ok = $bal['isUnpaid'] && $diffDays >= 0 && $diffDays <= max(0, $dueDays); break;
                case 'overdue': $ok = $bal['isUnpaid'] && $diffDays < 0; break;
                case 'manual': $ok = isset($manualSelected[$t['id']]); break;
            }
            if ($ok) $matched[] = $t;
        }

        $retainedCount = 0;
        $excludedCount = 0;
        $missingPhoneCount = 0;
        $invalidPhoneCount = 0;
        $optedOutCount = 0;
        $manualExcludedCount = 0;
        $outside24hCount = 0;
        $active24hCount = 0;
        $recipients = [];

        foreach ($matched as $t) {
            $prop = $propsById[$t['propertyId']] ?? null;
            $owner = ($prop && isset($ownersById[$prop['ownerId']])) ? $ownersById[$prop['ownerId']] : null;
            $rawPhone = trim((string)($t['whatsappPhone'] ?: ($t['phone'] ?? '')));
            $norm = $this->normalizePhoneE164($rawPhone, (string)($agency['phonePrefix'] ?? ''));
            $win = $this->getConversationWindowInfo($t['id']);
            if ($win['hasActive24hWindow']) $active24hCount++;

            $vars = $this->buildTenantVariables($t, $prop, $owner, $agency, $paymentsArr, $targetPeriod);
            $rendered = $this->renderMessageTemplate($templateText, $vars);
            $optIn = !isset($t['whatsappOptIn']) || (bool)$t['whatsappOptIn'];

            $eligible = true;
            $cat = null;
            $reason = null;

            if (isset($manualExcluded[$t['id']])) {
                $eligible = false;
                $cat = 'manual_excluded';
                $reason = "Exclu manuellement par l'opérateur";
                $manualExcludedCount++;
            } elseif ($rawPhone === '') {
                $eligible = false;
                $cat = 'missing_phone';
                $reason = 'Aucun numéro de téléphone enregistré';
                $missingPhoneCount++;
            } elseif (!$norm['valid']) {
                $eligible = false;
                $cat = 'invalid_phone';
                $reason = $norm['reason'] ?? 'Numéro invalide';
                $invalidPhoneCount++;
            } elseif (!$optIn) {
                $eligible = false;
                $cat = 'opted_out';
                $reason = !empty($t['whatsappOptOutReason']) ? $t['whatsappOptOutReason'] : 'Locataire désinscrit des campagnes WhatsApp (opt-out)';
                $optedOutCount++;
            } elseif ($messageMode === 'freeform' && !$win['hasActive24hWindow']) {
                $eligible = false;
                $cat = 'outside_24h_window';
                $reason = 'Hors fenêtre WhatsApp 24h : modèle Twilio approuvé requis';
                $outside24hCount++;
            }

            if ($eligible) $retainedCount++;
            else $excludedCount++;

            $recipients[] = [
                'tenantId' => $t['id'],
                'fullName' => trim($t['firstName'] . ' ' . $t['lastName']),
                'propertyName' => $prop['name'] ?? 'Bien non renseigné',
                'ownerName' => $owner ? trim($owner['firstName'] . ' ' . $owner['lastName']) : 'Propriétaire',
                'rawPhone' => $rawPhone,
                'formattedPhone' => $norm['valid'] ? $norm['e164'] : '',
                'eligible' => $eligible,
                'exclusionCategory' => $cat,
                'exclusionReason' => $reason,
                'hasActive24hWindow' => $win['hasActive24hWindow'],
                'windowExpiresAt' => $win['windowExpiresAt'],
                'renderedMessage' => $rendered,
                'variables' => $vars,
            ];
        }

        return [
            'retainedCount' => $retainedCount,
            'excludedCount' => $excludedCount,
            'missingPhoneCount' => $missingPhoneCount,
            'invalidPhoneCount' => $invalidPhoneCount,
            'optedOutCount' => $optedOutCount,
            'manualExcludedCount' => $manualExcludedCount,
            'outside24hCount' => $outside24hCount,
            'active24hCount' => $active24hCount,
            'recipients' => $recipients,
            'costEstimate' => $this->computeCostEstimate($retainedCount, $messageMode === 'template'),
        ];
    }

    public function listTemplates(): array
    {
        $rows = $this->pdo->query("SELECT * FROM whatsappTemplates ORDER BY createdAt DESC")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $decoded = json_decode((string)($r['variablesMapping'] ?? '[]'), true);
            $r['variablesMapping'] = is_array($decoded) ? $decoded : [];
        }
        return $rows;
    }

    public function saveTemplate(array $body): array
    {
        $id = trim((string)($body['id'] ?? '')) ?: gesimmoUuid();
        $contentSid = trim((string)($body['contentSid'] ?? ''));
        $name = trim((string)($body['name'] ?? ''));
        $preview = trim((string)($body['bodyPreview'] ?? ''));
        if ($name === '' || $contentSid === '' || $preview === '') {
            gesimmoJson(400, ['message' => 'Nom, Content SID Twilio (HX...) et aperçu du contenu sont requis.']);
        }
        if (!preg_match('/^HX[0-9a-fA-F]{16,}$/', $contentSid)) {
            gesimmoJson(400, ['message' => 'Content SID Twilio invalide : format attendu HX...']);
        }

        $exSt = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE id = ?");
        $exSt->execute([$id]);
        $existing = $exSt->fetch(PDO::FETCH_ASSOC) ?: null;
        $contentChanged = !$existing || ($existing['contentSid'] ?? '') !== $contentSid;

        $category = in_array($body['category'] ?? '', ['UTILITY', 'MARKETING', 'AUTHENTICATION'], true) ? $body['category'] : 'UTILITY';
        $language = trim((string)($body['language'] ?? 'fr')) ?: 'fr';
        $tplType = trim((string)($body['templateType'] ?? 'information_generale')) ?: 'information_generale';
        $varsJson = json_encode(is_array($body['variablesMapping'] ?? null) ? $body['variablesMapping'] : []);
        $approvalStatus = $contentChanged ? 'pending' : (string)($existing['approvalStatus'] ?? 'pending');
        $rejReason = $contentChanged ? null : ($existing['rejectionReason'] ?? null);
        $checkedAt = $contentChanged ? null : ($existing['approvalCheckedAt'] ?? null);
        $nowSql = date('Y-m-d H:i:s');
        $createdAt = $existing['createdAt'] ?? $nowSql;

        $this->pdo->prepare("REPLACE INTO whatsappTemplates (id, contentSid, name, templateType, category, language, bodyPreview, variablesMapping, approvalStatus, rejectionReason, approvalCheckedAt, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
            ->execute([$id, $contentSid, $name, $tplType, $category, $language, $preview, $varsJson, $approvalStatus, $rejReason, $checkedAt, $createdAt, $nowSql]);

        $st = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE id = ?");
        $st->execute([$id]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        $row['variablesMapping'] = json_decode((string)$row['variablesMapping'], true) ?: [];
        return $row;
    }

    public function checkTemplateApprovalById(string $id): array
    {
        $st = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE id = ?");
        $st->execute([$id]);
        $tpl = $st->fetch(PDO::FETCH_ASSOC);
        if (!$tpl) {
            gesimmoJson(404, ['message' => 'Modèle introuvable.']);
        }
        $secrets = $this->getSecrets();
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '') {
            return ['ok' => false, 'template' => $tpl, 'message' => 'Twilio Account SID et Auth Token non configurés.'];
        }
        $sid = trim((string)$tpl['contentSid']);
        $url = $this->getTwilioContentBase() . '/v1/Content/' . rawurlencode($sid) . '/ApprovalRequests';
        $res = $this->callTwilioJson($url, $secrets);
        if (!$res['ok']) {
            $tpl['variablesMapping'] = json_decode((string)($tpl['variablesMapping'] ?? '[]'), true) ?: [];
            return ['ok' => false, 'template' => $tpl, 'message' => $res['errorMessage'] ?? 'Erreur Twilio Content API.'];
        }
        $wa = $res['data']['whatsapp'] ?? $res['data'] ?? [];
        $rawStatus = strtolower((string)($wa['status'] ?? 'pending'));
        $mapped = $rawStatus === 'approved' ? 'approved' : ($rawStatus === 'rejected' ? 'rejected' : ($rawStatus === 'unsubmitted' ? 'unsubmitted' : 'pending'));
        $rej = $wa['rejection_reason'] ?? null;
        $cat = strtoupper((string)($wa['category'] ?? $tpl['category']));
        if (!in_array($cat, ['UTILITY', 'MARKETING', 'AUTHENTICATION'], true)) $cat = $tpl['category'];
        $nowSql = date('Y-m-d H:i:s');

        $this->pdo->prepare("UPDATE whatsappTemplates SET approvalStatus=?, rejectionReason=?, category=?, approvalCheckedAt=?, updatedAt=? WHERE id=?")
            ->execute([$mapped, $rej, $cat, $nowSql, $nowSql, $id]);

        $st->execute([$id]);
        $updated = $st->fetch(PDO::FETCH_ASSOC);
        $updated['variablesMapping'] = json_decode((string)($updated['variablesMapping'] ?? '[]'), true) ?: [];
        return ['ok' => true, 'template' => $updated, 'message' => "Statut Twilio vérifié : $mapped."];
    }

    public function syncTemplatesFromTwilio(): array
    {
        $secrets = $this->getSecrets();
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '') {
            return ['ok' => false, 'syncedCount' => 0, 'message' => 'Identifiants Twilio manquants.', 'templates' => $this->listTemplates()];
        }
        $url = $this->getTwilioContentBase() . '/v1/Content?PageSize=50';
        $res = $this->callTwilioJson($url, $secrets);
        if (!$res['ok']) {
            return ['ok' => false, 'syncedCount' => 0, 'message' => $res['errorMessage'] ?? 'Erreur Twilio Content API.', 'templates' => $this->listTemplates()];
        }

        $contents = is_array($res['data']['contents'] ?? null) ? $res['data']['contents'] : [];
        $synced = 0;
        $nowSql = date('Y-m-d H:i:s');
        foreach ($contents as $item) {
            $cSid = trim((string)($item['sid'] ?? ''));
            if ($cSid === '') continue;
            $bodyPreview = $item['types']['twilio/text']['body'] ?? ($item['types']['whatsapp/card']['body'] ?? ($item['friendly_name'] ?? ''));
            $exSt = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE contentSid = ? LIMIT 1");
            $exSt->execute([$cSid]);
            $ex = $exSt->fetch(PDO::FETCH_ASSOC);
            if ($ex) {
                $id = $ex['id'];
                $this->pdo->prepare("UPDATE whatsappTemplates SET name=?, bodyPreview=?, language=?, updatedAt=? WHERE id=?")
                    ->execute([$item['friendly_name'] ?? $ex['name'], $bodyPreview ?: $ex['bodyPreview'], $item['language'] ?? $ex['language'], $nowSql, $id]);
            } else {
                $id = gesimmoUuid();
                $this->pdo->prepare("INSERT INTO whatsappTemplates (id, contentSid, name, templateType, category, language, bodyPreview, variablesMapping, approvalStatus, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
                    ->execute([$id, $cSid, $item['friendly_name'] ?? $cSid, 'information_generale', 'UTILITY', $item['language'] ?? 'fr', (string)$bodyPreview, '[]', 'pending', $nowSql, $nowSql]);
            }
            $this->checkTemplateApprovalById($id);
            $synced++;
        }
        return ['ok' => true, 'syncedCount' => $synced, 'message' => "$synced modèle(s) synchronisé(s) depuis Twilio.", 'templates' => $this->listTemplates()];
    }

    public function dispatchMessageViaTwilio(array $payload): array
    {
        $secrets = $this->getSecrets();
        $s = $this->getSettingsRow();
        $whatsappFrom = trim((string)($this->config['TWILIO_WHATSAPP_FROM'] ?? '')) ?: (string)($s['whatsappFrom'] ?? '');
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '' || $whatsappFrom === '') {
            return ['ok' => false, 'errorCode' => 'NOT_CONFIGURED', 'errorMessage' => 'Intégration Twilio non configurée.'];
        }
        $normFrom = $this->normalizePhoneE164($whatsappFrom);
        if (!$normFrom['valid']) {
            return ['ok' => false, 'errorCode' => 'INVALID_FROM', 'errorMessage' => 'Numéro WhatsApp Twilio expéditeur invalide.'];
        }

        $formParams = [
            'From' => $this->formatWhatsAppAddress($normFrom['e164']),
            'To' => $this->formatWhatsAppAddress($payload['toE164']),
        ];
        $cb = trim((string)($payload['statusCallbackUrl'] ?? ($this->config['TWILIO_STATUS_CALLBACK_URL'] ?? ($s['statusCallbackUrl'] ?? ''))));
        if ($cb !== '' && preg_match('/^https?:\/\//i', $cb)) {
            $formParams['StatusCallback'] = $cb;
        }
        if (($payload['messageMode'] ?? 'template') === 'template') {
            if (empty($payload['contentSid'])) {
                return ['ok' => false, 'errorCode' => 'MISSING_CONTENT_SID', 'errorMessage' => 'ContentSid du modèle manquant.'];
            }
            $formParams['ContentSid'] = $payload['contentSid'];
            if (!empty($payload['contentVariables']) && is_array($payload['contentVariables'])) {
                $formParams['ContentVariables'] = json_encode($payload['contentVariables'], JSON_UNESCAPED_UNICODE);
            }
        } else {
            $formParams['Body'] = (string)$payload['body'];
        }

        $url = $this->getTwilioApiBase() . '/2010-04-01/Accounts/' . rawurlencode($secrets['accountSid']) . '/Messages.json';
        $res = $this->callTwilioJson($url, $secrets, 'POST', $formParams);
        if (!$res['ok']) {
            return [
                'ok' => false,
                'errorCode' => isset($res['data']['code']) ? (string)$res['data']['code'] : (string)$res['status'],
                'errorMessage' => $res['errorMessage'] ?? 'Échec Twilio.',
            ];
        }
        return [
            'ok' => true,
            'sid' => (string)($res['data']['sid'] ?? ''),
            'initialStatus' => strtolower((string)($res['data']['status'] ?? 'queued')),
        ];
    }

    public function sendTestMessage(array $body): array
    {
        $agency = $this->getAgencyRow();
        $normTo = $this->normalizePhoneE164((string)($body['to'] ?? ''), (string)($agency['phonePrefix'] ?? ''));
        if (!$normTo['valid']) {
            gesimmoJson(400, ['message' => $normTo['reason'] ?? 'Numéro destinataire invalide.']);
        }

        $tenants = $this->pdo->query("SELECT * FROM tenants WHERE (deletedFromRecovery IS NULL OR deletedFromRecovery = 0)")->fetchAll(PDO::FETCH_ASSOC);
        $matchedTenant = null;
        foreach ($tenants as $t) {
            $n = $this->normalizePhoneE164((string)($t['whatsappPhone'] ?: ($t['phone'] ?? '')), (string)($agency['phonePrefix'] ?? ''));
            if ($n['valid'] && $n['e164'] === $normTo['e164']) {
                $matchedTenant = $t;
                break;
            }
        }
        if ($matchedTenant && isset($matchedTenant['whatsappOptIn']) && !(bool)$matchedTenant['whatsappOptIn']) {
            gesimmoJson(400, ['message' => 'Envoi bloqué : ce locataire est désinscrit (opt-out) des messages WhatsApp.']);
        }

        $mode = ($body['messageMode'] ?? 'template') === 'freeform' ? 'freeform' : 'template';
        $contentSid = null;
        $contentVars = [];
        $msgBody = trim((string)($body['body'] ?? ''));

        if ($mode === 'template') {
            $tSt = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE id = ?");
            $tSt->execute([$body['templateId'] ?? '']);
            $tpl = $tSt->fetch(PDO::FETCH_ASSOC);
            if (!$tpl) gesimmoJson(404, ['message' => 'Modèle WhatsApp introuvable.']);
            if (($tpl['approvalStatus'] ?? '') !== 'approved') {
                gesimmoJson(400, ['code' => 'TEMPLATE_NOT_APPROVED', 'message' => "Ce modèle ({$tpl['name']}) n'est pas approuvé par Twilio/Meta."]);
            }
            $contentSid = $tpl['contentSid'];
            $vars = [
                'prenom' => $matchedTenant ? $matchedTenant['firstName'] : 'Test',
                'nom' => $matchedTenant ? $matchedTenant['lastName'] : 'GESIMMO',
                'telephone' => $normTo['e164'],
                'bien' => 'Bien test',
                'proprietaire' => 'Propriétaire test',
                'montant_loyer' => '50 000 ' . ($agency['currency'] ?? 'FCFA'),
                'montant_impaye' => '0 ' . ($agency['currency'] ?? 'FCFA'),
                'date_echeance' => date('05/m/Y'),
                'mois_concerne' => $this->formatFrenchMonth(date('Y-m')),
                'agence' => $agency['name'] ?? 'GESIMMO Pro',
            ];
            $mapping = json_decode((string)($tpl['variablesMapping'] ?? '[]'), true) ?: [];
            $contentVars = $this->buildContentVariablesMap($mapping, $vars);
            $msgBody = $this->renderMessageTemplate((string)$tpl['bodyPreview'], $vars);
        } else {
            if ($msgBody === '') gesimmoJson(400, ['message' => 'Le texte du message libre est requis.']);
            $win = $matchedTenant ? $this->getConversationWindowInfo($matchedTenant['id']) : ['hasActive24hWindow' => false];
            if (!$win['hasActive24hWindow']) {
                gesimmoJson(400, ['code' => 'OUTSIDE_24H_WINDOW', 'message' => "Envoi libre refusé hors fenêtre de 24h : utilisez un modèle WhatsApp approuvé par Twilio."]);
            }
        }

        $res = $this->dispatchMessageViaTwilio([
            'toE164' => $normTo['e164'],
            'messageMode' => $mode,
            'body' => $msgBody,
            'contentSid' => $contentSid,
            'contentVariables' => $contentVars,
        ]);
        if (!$res['ok']) {
            gesimmoJson(400, ['message' => $res['errorMessage'], 'errorCode' => $res['errorCode'] ?? null]);
        }
        return [
            'success' => true,
            'twilioMessageSid' => $res['sid'],
            'twilioInitialStatus' => $res['initialStatus'],
            'to' => $normTo['e164'],
        ];
    }

    public function createCampaign(array $body, array $session): array
    {
        $secrets = $this->getSecrets();
        $cfg = $this->getPublicConfig();
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '' || $cfg['whatsappFrom'] === '') {
            gesimmoJson(400, ['code' => 'TWILIO_NOT_CONFIGURED', 'message' => 'Configuration Twilio incomplète.']);
        }
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '') gesimmoJson(400, ['message' => 'Le nom de la campagne est requis.']);

        $mode = ($body['messageMode'] ?? 'template') === 'freeform' ? 'freeform' : 'template';
        $tpl = null;
        $effectiveText = trim((string)($body['messageTemplate'] ?? ''));
        if ($mode === 'template') {
            $tSt = $this->pdo->prepare("SELECT * FROM whatsappTemplates WHERE id = ?");
            $tSt->execute([$body['templateId'] ?? '']);
            $tpl = $tSt->fetch(PDO::FETCH_ASSOC);
            if (!$tpl) gesimmoJson(400, ['message' => 'Veuillez sélectionner un modèle WhatsApp Twilio.']);
            if (($tpl['approvalStatus'] ?? '') !== 'approved') {
                gesimmoJson(400, ['code' => 'TEMPLATE_NOT_APPROVED', 'message' => "Envoi bloqué : le modèle « {$tpl['name']} » n'est pas approuvé par Twilio/Meta."]);
            }
            if ($effectiveText === '') $effectiveText = (string)$tpl['bodyPreview'];
        } elseif ($effectiveText === '') {
            gesimmoJson(400, ['message' => 'Le texte du message est requis.']);
        }

        $preview = $this->selectAndPreviewRecipients([
            'selectionMode' => $body['selectionMode'] ?? 'all_valid',
            'selectionFilter' => $body['selectionFilter'] ?? [],
            'messageMode' => $mode,
            'messageTemplate' => $effectiveText,
        ]);
        if (empty($preview['recipients'])) {
            gesimmoJson(400, ['message' => 'Aucun locataire ne correspond aux critères sélectionnés.']);
        }
        if ($mode === 'freeform' && $preview['retainedCount'] === 0 && $preview['outside24hCount'] > 0) {
            gesimmoJson(400, ['code' => 'OUTSIDE_24H_WINDOW', 'message' => "Envoi libre impossible : aucun destinataire n'est dans la fenêtre active de 24h."]);
        }

        $campaignId = gesimmoUuid();
        $nowSql = date('Y-m-d H:i:s');
        $mapping = $tpl ? (json_decode((string)($tpl['variablesMapping'] ?? '[]'), true) ?: []) : [];

        $this->pdo->beginTransaction();
        try {
            $cost = $preview['costEstimate'];
            $this->pdo->prepare("INSERT INTO whatsappCampaigns (id, name, selectionMode, selectionFilter, messageMode, templateId, templateName, contentSid, messageTemplate, status, totalRecipients, estimatedTwilioCost, estimatedMetaCost, estimatedExtraCost, estimatedTotalCost, costCurrency, createdBy, createdByName, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                ->execute([
                    $campaignId, $name, $body['selectionMode'] ?? 'all_valid',
                    json_encode($body['selectionFilter'] ?? []), $mode,
                    $tpl['id'] ?? null, $tpl['name'] ?? null, $tpl['contentSid'] ?? null,
                    $effectiveText, 'queued', count($preview['recipients']),
                    $cost['twilioCost'], $cost['metaCost'], $cost['extraCost'], $cost['totalCost'],
                    $cost['currency'], $session['userId'], $session['fullName'] ?? '', $nowSql, $nowSql
                ]);

            $mStmt = $this->pdo->prepare("INSERT INTO whatsappMessages (id, campaignId, tenantId, recipientName, rawPhone, formattedPhone, renderedBody, contentVariables, status, exclusionReason, retryCount, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)");
            foreach ($preview['recipients'] as $r) {
                $status = 'pending';
                if (!$r['eligible']) {
                    $status = ($r['exclusionCategory'] === 'invalid_phone') ? 'invalid_number' : 'excluded';
                }
                $cVars = ($mode === 'template' && $tpl) ? json_encode($this->buildContentVariablesMap($mapping, $r['variables'])) : null;
                $mStmt->execute([
                    gesimmoUuid(), $campaignId, $r['tenantId'], $r['fullName'],
                    $r['rawPhone'], $r['formattedPhone'], $r['renderedMessage'], $cVars,
                    $status, $r['exclusionReason'] ?? null, 0, $nowSql, $nowSql
                ]);
            }
            $this->recalculateCampaignStats($campaignId);
            $this->pdo->commit();
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) $this->pdo->rollBack();
            throw $e;
        }

        return $this->getCampaignDetail($campaignId);
    }

    public function mapTwilioStatusToInternal(string $twilioStatus): string
    {
        switch (strtolower($twilioStatus)) {
            case 'queued':
            case 'accepted':
            case 'sending':
            case 'scheduled':
                return 'sending';
            case 'sent': return 'sent';
            case 'delivered': return 'delivered';
            case 'read': return 'read';
            case 'failed':
            case 'undelivered':
            case 'canceled':
                return 'failed';
            default:
                return 'sending';
        }
    }

    private function applyMonotonicStatusUpdate(array $msg, string $twilioStatus, string $nowSql, ?string $errCode = null, ?string $errReason = null): bool
    {
        $target = $this->mapTwilioStatusToInternal($twilioStatus);
        $current = (string)$msg['status'];
        if ($current === $target) return false;
        $rank = ['pending' => 0, 'sending' => 1, 'sent' => 2, 'delivered' => 3, 'read' => 4, 'failed' => 2];
        if (in_array($current, ['delivered', 'read'], true) && ($rank[$target] ?? 0) < ($rank[$current] ?? 0)) return false;
        if ($current === 'read' && $target !== 'read') return false;
        if ($current === 'delivered' && $target === 'failed') return false;

        $sentAt = $msg['sentAt'] ?: (in_array($target, ['sent', 'delivered', 'read'], true) ? $nowSql : null);
        $delivAt = $msg['deliveredAt'] ?: (in_array($target, ['delivered', 'read'], true) ? $nowSql : null);
        $readAt = $msg['readAt'] ?: ($target === 'read' ? $nowSql : null);
        $eCode = $target === 'failed' ? ($errCode ?: ($msg['errorCode'] ?: 'TWILIO_ERROR')) : $msg['errorCode'];
        $eReason = $target === 'failed' ? ($errReason ?: ($msg['errorReason'] ?: "Statut Twilio : $twilioStatus")) : $msg['errorReason'];

        $this->pdo->prepare("UPDATE whatsappMessages SET status=?, sentAt=?, deliveredAt=?, readAt=?, errorCode=?, errorReason=?, updatedAt=? WHERE id=?")
            ->execute([$target, $sentAt, $delivAt, $readAt, $eCode, $eReason, $nowSql, $msg['id']]);
        return true;
    }

    public function recalculateCampaignStats(string $campaignId): ?array
    {
        $cSt = $this->pdo->prepare("SELECT * FROM whatsappCampaigns WHERE id = ?");
        $cSt->execute([$campaignId]);
        $campaign = $cSt->fetch(PDO::FETCH_ASSOC);
        if (!$campaign) return null;

        $mSt = $this->pdo->prepare("SELECT status FROM whatsappMessages WHERE campaignId = ?");
        $mSt->execute([$campaignId]);
        $rows = $mSt->fetchAll(PDO::FETCH_ASSOC);

        $counts = ['pending' => 0, 'sending' => 0, 'sent' => 0, 'delivered' => 0, 'read' => 0, 'failed' => 0, 'invalid_number' => 0, 'excluded' => 0, 'cancelled' => 0];
        foreach ($rows as $r) {
            if (isset($counts[$r['status']])) $counts[$r['status']]++;
        }

        $nowSql = date('Y-m-d H:i:s');
        $successCount = $counts['sent'] + $counts['delivered'] + $counts['read'] + $counts['sending'];
        $completedAt = $campaign['completedAt'];
        if ($counts['pending'] > 0 && ($successCount > 0 || $counts['failed'] > 0)) {
            $status = 'processing';
        } elseif ($counts['pending'] > 0) {
            $status = 'queued';
        } elseif ($counts['cancelled'] > 0 && $successCount === 0 && $counts['failed'] === 0) {
            $status = 'cancelled';
            if (!$completedAt) $completedAt = $nowSql;
        } elseif ($counts['failed'] > 0 && $successCount === 0) {
            $status = 'failed';
            if (!$completedAt) $completedAt = $nowSql;
        } elseif ($counts['failed'] > 0 || $counts['invalid_number'] > 0) {
            $status = $counts['sending'] > 0 ? 'processing' : 'partial_error';
            if ($counts['sending'] === 0 && !$completedAt) $completedAt = $nowSql;
        } elseif ($counts['sending'] > 0) {
            $status = 'processing';
        } else {
            $status = 'completed';
            if (!$completedAt) $completedAt = $nowSql;
        }

        $this->pdo->prepare("UPDATE whatsappCampaigns SET status=?, totalRecipients=?, pendingCount=?, sendingCount=?, sentCount=?, deliveredCount=?, readCount=?, failedCount=?, invalidCount=?, excludedCount=?, cancelledCount=?, completedAt=?, updatedAt=? WHERE id=?")
            ->execute([
                $status, count($rows), $counts['pending'], $counts['sending'], $counts['sent'],
                $counts['delivered'], $counts['read'], $counts['failed'], $counts['invalid_number'],
                $counts['excluded'], $counts['cancelled'], $completedAt, $nowSql, $campaignId
            ]);

        $cSt->execute([$campaignId]);
        return $this->formatCampaignRow($cSt->fetch(PDO::FETCH_ASSOC));
    }

    private function formatCampaignRow(array $c): array
    {
        $c['selectionFilter'] = json_decode((string)($c['selectionFilter'] ?? '{}'), true) ?: [];
        foreach (['totalRecipients', 'pendingCount', 'sendingCount', 'sentCount', 'deliveredCount', 'readCount', 'failedCount', 'invalidCount', 'excludedCount', 'cancelledCount'] as $k) {
            $c[$k] = (int)($c[$k] ?? 0);
        }
        foreach (['estimatedTwilioCost', 'estimatedMetaCost', 'estimatedExtraCost', 'estimatedTotalCost'] as $k) {
            $c[$k] = $c[$k] !== null ? (float)$c[$k] : null;
        }
        return $c;
    }

    private function formatMessageRow(array $m): array
    {
        $m['retryCount'] = (int)($m['retryCount'] ?? 0);
        $m['contentVariables'] = !empty($m['contentVariables']) ? (json_decode((string)$m['contentVariables'], true) ?: []) : null;
        return $m;
    }

    public function listCampaigns(): array
    {
        $rows = $this->pdo->query("SELECT * FROM whatsappCampaigns ORDER BY createdAt DESC")->fetchAll(PDO::FETCH_ASSOC);
        return array_map([$this, 'formatCampaignRow'], $rows);
    }

    public function getCampaignDetail(string $campaignId): array
    {
        $cSt = $this->pdo->prepare("SELECT * FROM whatsappCampaigns WHERE id = ?");
        $cSt->execute([$campaignId]);
        $c = $cSt->fetch(PDO::FETCH_ASSOC);
        if (!$c) gesimmoJson(404, ['message' => 'Campagne introuvable.']);

        $mSt = $this->pdo->prepare("SELECT * FROM whatsappMessages WHERE campaignId = ? ORDER BY createdAt ASC");
        $mSt->execute([$campaignId]);
        $msgs = array_map([$this, 'formatMessageRow'], $mSt->fetchAll(PDO::FETCH_ASSOC));
        return ['campaign' => $this->formatCampaignRow($c), 'messages' => $msgs];
    }

    public function processBatch(string $campaignId, int $batchSize = 5): array
    {
        $batchSize = min(10, max(1, $batchSize));
        $nowSql = date('Y-m-d H:i:s');

        $this->pdo->beginTransaction();
        $cSt = $this->pdo->prepare("SELECT * FROM whatsappCampaigns WHERE id = ? FOR UPDATE");
        $cSt->execute([$campaignId]);
        $campaign = $cSt->fetch(PDO::FETCH_ASSOC);
        if (!$campaign) {
            $this->pdo->rollBack();
            gesimmoJson(404, ['message' => 'Campagne introuvable.']);
        }

        $mSt = $this->pdo->prepare("SELECT * FROM whatsappMessages WHERE campaignId = ? AND status = 'pending' ORDER BY createdAt ASC LIMIT $batchSize FOR UPDATE");
        $mSt->execute([$campaignId]);
        $pending = $mSt->fetchAll(PDO::FETCH_ASSOC);
        if (empty($pending)) {
            $this->pdo->commit();
            $detail = $this->getCampaignDetail($campaignId);
            return array_merge(['processedCount' => 0, 'remainingPending' => $detail['campaign']['pendingCount']], $detail);
        }

        if (empty($campaign['startedAt'])) {
            $this->pdo->prepare("UPDATE whatsappCampaigns SET startedAt=? WHERE id=?")->execute([$nowSql, $campaignId]);
        }
        $updLock = $this->pdo->prepare("UPDATE whatsappMessages SET status='sending', updatedAt=? WHERE id=?");
        foreach ($pending as $m) {
            $updLock->execute([$nowSql, $m['id']]);
        }
        $this->recalculateCampaignStats($campaignId);
        $this->pdo->commit();

        foreach ($pending as $idx => $m) {
            $tSt = $this->pdo->prepare("SELECT whatsappOptIn, whatsappOptOutReason FROM tenants WHERE id = ? LIMIT 1");
            $tSt->execute([$m['tenantId']]);
            $tRow = $tSt->fetch(PDO::FETCH_ASSOC);
            $ts = date('Y-m-d H:i:s');

            if ($tRow && isset($tRow['whatsappOptIn']) && !(bool)$tRow['whatsappOptIn']) {
                $this->pdo->prepare("UPDATE whatsappMessages SET status='excluded', exclusionReason=?, updatedAt=? WHERE id=?")
                    ->execute([$tRow['whatsappOptOutReason'] ?: 'Désinscrit avant traitement', $ts, $m['id']]);
                continue;
            }
            if ($campaign['messageMode'] === 'freeform') {
                $win = $this->getConversationWindowInfo($m['tenantId']);
                if (!$win['hasActive24hWindow']) {
                    $this->pdo->prepare("UPDATE whatsappMessages SET status='failed', errorCode='OUTSIDE_24H_WINDOW', errorReason=?, updatedAt=? WHERE id=?")
                        ->execute(['Fenêtre WhatsApp 24h expirée avant envoi.', $ts, $m['id']]);
                    continue;
                }
            }

            $cVars = !empty($m['contentVariables']) ? (json_decode((string)$m['contentVariables'], true) ?: []) : [];
            $dispatch = $this->dispatchMessageViaTwilio([
                'toE164' => $m['formattedPhone'],
                'messageMode' => $campaign['messageMode'],
                'body' => $m['renderedBody'],
                'contentSid' => $campaign['contentSid'],
                'contentVariables' => $cVars,
            ]);

            if ($dispatch['ok']) {
                $mapped = $this->mapTwilioStatusToInternal($dispatch['initialStatus']);
                $sentAt = $mapped === 'sent' || $mapped === 'delivered' ? $ts : null;
                $delivAt = $mapped === 'delivered' ? $ts : null;
                $this->pdo->prepare("UPDATE whatsappMessages SET twilioMessageSid=?, twilioInitialStatus=?, status=?, sentAt=?, deliveredAt=?, updatedAt=? WHERE id=?")
                    ->execute([$dispatch['sid'], $dispatch['initialStatus'], $mapped, $sentAt, $delivAt, $ts, $m['id']]);
                $this->pdo->prepare("INSERT INTO whatsappConversations (tenantId, formattedPhone, lastOutboundAt, updatedAt) VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE formattedPhone=VALUES(formattedPhone), lastOutboundAt=VALUES(lastOutboundAt), updatedAt=VALUES(updatedAt)")
                    ->execute([$m['tenantId'], $m['formattedPhone'], $ts, $ts]);
            } else {
                $this->pdo->prepare("UPDATE whatsappMessages SET status='failed', errorCode=?, errorReason=?, updatedAt=? WHERE id=?")
                    ->execute([$dispatch['errorCode'], $dispatch['errorMessage'], $ts, $m['id']]);
            }
            if ($idx < count($pending) - 1) usleep(120000);
        }

        $this->recalculateCampaignStats($campaignId);
        $detail = $this->getCampaignDetail($campaignId);
        return array_merge(['processedCount' => count($pending), 'remainingPending' => $detail['campaign']['pendingCount']], $detail);
    }

    public function syncCampaignStatuses(string $campaignId): array
    {
        $secrets = $this->getSecrets();
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '') {
            return array_merge(['updatedCount' => 0], $this->getCampaignDetail($campaignId));
        }
        $st = $this->pdo->prepare("SELECT * FROM whatsappMessages WHERE campaignId = ? AND twilioMessageSid IS NOT NULL AND status IN ('sending', 'sent', 'delivered')");
        $st->execute([$campaignId]);
        $msgs = $st->fetchAll(PDO::FETCH_ASSOC);
        $updated = 0;
        $nowSql = date('Y-m-d H:i:s');
        foreach ($msgs as $m) {
            $url = $this->getTwilioApiBase() . '/2010-04-01/Accounts/' . rawurlencode($secrets['accountSid']) . '/Messages/' . rawurlencode($m['twilioMessageSid']) . '.json';
            $res = $this->callTwilioJson($url, $secrets);
            if ($res['ok'] && !empty($res['data']['status'])) {
                if ($this->applyMonotonicStatusUpdate($m, (string)$res['data']['status'], $nowSql, isset($res['data']['error_code']) ? (string)$res['data']['error_code'] : null, $res['data']['error_message'] ?? null)) {
                    $updated++;
                }
            }
        }
        $this->recalculateCampaignStats($campaignId);
        return array_merge(['updatedCount' => $updated], $this->getCampaignDetail($campaignId));
    }

    public function retryFailed(string $campaignId): array
    {
        $st = $this->pdo->prepare("SELECT * FROM whatsappMessages WHERE campaignId = ? AND status = 'failed'");
        $st->execute([$campaignId]);
        $failed = $st->fetchAll(PDO::FETCH_ASSOC);
        if (empty($failed)) {
            gesimmoJson(400, ['message' => 'Aucun message en échec à relancer pour cette campagne.']);
        }
        $nowSql = date('Y-m-d H:i:s');
        $requeued = 0;
        foreach ($failed as $m) {
            $tSt = $this->pdo->prepare("SELECT whatsappOptIn, whatsappOptOutReason FROM tenants WHERE id = ?");
            $tSt->execute([$m['tenantId']]);
            $t = $tSt->fetch(PDO::FETCH_ASSOC);
            if ($t && isset($t['whatsappOptIn']) && !(bool)$t['whatsappOptIn']) {
                $this->pdo->prepare("UPDATE whatsappMessages SET status='excluded', exclusionReason=?, updatedAt=? WHERE id=?")
                    ->execute([$t['whatsappOptOutReason'] ?: 'Locataire désinscrit', $nowSql, $m['id']]);
                continue;
            }
            $this->pdo->prepare("UPDATE whatsappMessages SET status='pending', twilioMessageSid=NULL, twilioInitialStatus=NULL, errorCode=NULL, errorReason=NULL, retryCount=retryCount+1, updatedAt=? WHERE id=?")
                ->execute([$nowSql, $m['id']]);
            $requeued++;
        }
        $this->pdo->prepare("UPDATE whatsappCampaigns SET completedAt=NULL WHERE id=?")->execute([$campaignId]);
        $this->recalculateCampaignStats($campaignId);
        return array_merge(['requeuedCount' => $requeued], $this->getCampaignDetail($campaignId));
    }

    public function cancelPending(string $campaignId): array
    {
        $nowSql = date('Y-m-d H:i:s');
        $st = $this->pdo->prepare("UPDATE whatsappMessages SET status='cancelled', updatedAt=? WHERE campaignId=? AND status='pending'");
        $st->execute([$nowSql, $campaignId]);
        $cancelled = $st->rowCount();
        $this->recalculateCampaignStats($campaignId);
        return array_merge(['cancelledCount' => $cancelled], $this->getCampaignDetail($campaignId));
    }

    public function verifyTwilioSignature(string $authToken, string $signatureHeader, array $candidateUrls, array $params): bool
    {
        if ($authToken === '' || trim($signatureHeader) === '') return false;
        ksort($params, SORT_STRING);
        foreach ($candidateUrls as $url) {
            if ($url === '') continue;
            $data = $url;
            foreach ($params as $k => $v) {
                $data .= $k . (is_scalar($v) ? (string)$v : '');
            }
            $expected = base64_encode(hash_hmac('sha1', $data, $authToken, true));
            if (hash_equals($expected, trim($signatureHeader))) {
                return true;
            }
        }
        return false;
    }

    public function buildWebhookCandidateUrls(?string $configuredUrl): array
    {
        $proto = gesimmoIsHttps() ? 'https' : 'http';
        $host = trim(explode(',', (string)($_SERVER['HTTP_X_FORWARDED_HOST'] ?? ($_SERVER['HTTP_HOST'] ?? '')))[0]);
        $reqUri = (string)($_SERVER['REQUEST_URI'] ?? '');
        $urls = [];
        if ($host !== '') {
            $urls[] = "$proto://$host$reqUri";
            $urls[] = "https://$host$reqUri";
            $urls[] = "http://$host$reqUri";
        }
        if ($configuredUrl && preg_match('/^https?:\/\//i', $configuredUrl)) {
            $urls[] = trim($configuredUrl);
        }
        return array_values(array_unique($urls));
    }

    public function handleStatusWebhook(array $payload): void
    {
        $sid = trim((string)($payload['MessageSid'] ?? ($payload['SmsSid'] ?? '')));
        $msgStatus = strtolower(trim((string)($payload['MessageStatus'] ?? ($payload['SmsStatus'] ?? ''))));
        $errCode = isset($payload['ErrorCode']) ? trim((string)$payload['ErrorCode']) : null;
        $errMsg = isset($payload['ErrorMessage']) ? trim((string)$payload['ErrorMessage']) : null;
        if ($sid === '' || $msgStatus === '') return;

        $dedupeKey = "status:$sid:$msgStatus:" . ($errCode ?? '');
        $ck = $this->pdo->prepare("SELECT id FROM whatsappWebhookEvents WHERE dedupeKey = ? LIMIT 1");
        $ck->execute([$dedupeKey]);
        if ($ck->fetch()) return;

        $nowSql = date('Y-m-d H:i:s');
        $this->pdo->prepare("INSERT INTO whatsappWebhookEvents (id, dedupeKey, eventType, twilioMessageSid, messageStatus, receivedAt) VALUES (?,?,?,?,?,?)")
            ->execute([gesimmoUuid(), $dedupeKey, 'status', $sid, $msgStatus, $nowSql]);

        $mSt = $this->pdo->prepare("SELECT * FROM whatsappMessages WHERE twilioMessageSid = ? LIMIT 1");
        $mSt->execute([$sid]);
        $msg = $mSt->fetch(PDO::FETCH_ASSOC);
        if (!$msg) return;

        $this->applyMonotonicStatusUpdate($msg, $msgStatus, $nowSql, $errCode, $errMsg);
        $this->recalculateCampaignStats($msg['campaignId']);
    }

    public function handleInboundWebhook(array $payload): void
    {
        $sid = trim((string)($payload['MessageSid'] ?? ($payload['SmsSid'] ?? '')));
        $fromRaw = trim((string)preg_replace('/^whatsapp:/i', '', (string)($payload['From'] ?? '')));
        $bodyText = trim((string)($payload['Body'] ?? ''));
        $agency = $this->getAgencyRow();
        $norm = $this->normalizePhoneE164($fromRaw, (string)($agency['phonePrefix'] ?? ''));
        $normalizedFrom = $norm['valid'] ? $norm['e164'] : $fromRaw;

        $dedupeKey = $sid !== '' ? "inbound:$sid" : 'inbound:' . $normalizedFrom . ':' . substr(hash('sha256', $bodyText), 0, 16) . ':' . floor(time() / 5);
        $ck = $this->pdo->prepare("SELECT id FROM whatsappWebhookEvents WHERE dedupeKey = ? LIMIT 1");
        $ck->execute([$dedupeKey]);
        if ($ck->fetch()) return;

        $nowSql = date('Y-m-d H:i:s');
        $this->pdo->prepare("INSERT INTO whatsappWebhookEvents (id, dedupeKey, eventType, twilioMessageSid, messageStatus, receivedAt) VALUES (?,?,?,?,?,?)")
            ->execute([gesimmoUuid(), $dedupeKey, 'inbound', $sid ?: null, 'received', $nowSql]);

        $words = preg_split('/\s+/', strtoupper($bodyText));
        $firstWord = $words[0] ?? '';
        $optAction = null;
        if (in_array($firstWord, self::OPT_OUT_KEYWORDS, true)) $optAction = 'opt_out';
        elseif (in_array($firstWord, self::OPT_IN_KEYWORDS, true)) $optAction = 'opt_in';

        $tenants = $this->pdo->query("SELECT * FROM tenants WHERE (deletedFromRecovery IS NULL OR deletedFromRecovery = 0)")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($tenants as $t) {
            $cand = $this->normalizePhoneE164((string)($t['whatsappPhone'] ?: ($t['phone'] ?? '')), (string)($agency['phonePrefix'] ?? ''));
            if (!$cand['valid'] || $cand['e164'] !== $normalizedFrom) continue;

            $truncatedBody = function_exists('mb_substr') ? mb_substr($bodyText, 0, 500) : substr($bodyText, 0, 500);
            $this->pdo->prepare("INSERT INTO whatsappConversations (tenantId, formattedPhone, lastInboundAt, lastInboundBody, updatedAt) VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE formattedPhone=VALUES(formattedPhone), lastInboundAt=VALUES(lastInboundAt), lastInboundBody=VALUES(lastInboundBody), updatedAt=VALUES(updatedAt)")
                ->execute([$t['id'], $normalizedFrom, $nowSql, $truncatedBody, $nowSql]);

            if ($optAction === 'opt_out') {
                $this->pdo->prepare("UPDATE tenants SET whatsappOptIn=0, whatsappOptOutReason=?, whatsappConsentUpdatedAt=? WHERE id=?")
                    ->execute(["Désinscription automatique via message WhatsApp ($firstWord)", $nowSql, $t['id']]);
            } elseif ($optAction === 'opt_in') {
                $this->pdo->prepare("UPDATE tenants SET whatsappOptIn=1, whatsappOptOutReason='', whatsappConsentUpdatedAt=? WHERE id=?")
                    ->execute([$nowSql, $t['id']]);
            }
        }
    }
}
