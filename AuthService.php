<?php
/**
 * Service d'authentification et de sessions serveur GESIMMO Pro (Architecture mono-agence)
 * - Hachage password_hash() / password_verify() (bcrypt) avec migration transparente des anciens mots de passe
 * - Cookies HttpOnly (SameSite=None; Secure; Partitioned en HTTPS/iframe, SameSite=Lax en HTTP local)
 * - Jetons CSRF obligatoires sur les mutations
 * - Limitation anti-brute-force (rate limiting)
 * - Rôles conservés uniquement : admin et agent
 */

class AuthService
{
    /** @var PDO */
    private $pdo;
    /** @var array */
    private $config;
    private const COOKIE_NAME = 'gesimmo_session';
    private const SESSION_TTL_SECONDS = 43200; // 12h
    private const MAX_FAILED_ATTEMPTS = 5;
    private const LOCKOUT_SECONDS = 900; // 15 min
    public const MIN_PASSWORD_LENGTH = 10;

    public function __construct(PDO $pdo, array $config)
    {
        $this->pdo = $pdo;
        $this->config = $config;
    }

    public function hashPassword(string $plain): string
    {
        return password_hash($plain, PASSWORD_BCRYPT, ['cost' => 11]);
    }

    public function generateRandomPassword(int $length = 14): string
    {
        $upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        $lower = 'abcdefghijkmnopqrstuvwxyz';
        $digits = '23456789';
        $symbols = '!@#$%&*?-_+=';
        $all = $upper . $lower . $digits . $symbols;

        $chars = [
            $upper[random_int(0, strlen($upper) - 1)],
            $lower[random_int(0, strlen($lower) - 1)],
            $digits[random_int(0, strlen($digits) - 1)],
            $symbols[random_int(0, strlen($symbols) - 1)],
        ];
        for ($i = count($chars); $i < $length; $i++) {
            $chars[] = $all[random_int(0, strlen($all) - 1)];
        }
        for ($i = count($chars) - 1; $i > 0; $i--) {
            $j = random_int(0, $i);
            $tmp = $chars[$i];
            $chars[$i] = $chars[$j];
            $chars[$j] = $tmp;
        }
        return implode('', $chars);
    }

    public function verifyPassword(string $plain, string $stored): array
    {
        $info = password_get_info($stored);
        if (!empty($info['algo'])) {
            $ok = password_verify($plain, $stored);
            $rehash = $ok && password_needs_rehash($stored, PASSWORD_BCRYPT, ['cost' => 11]);
            return ['valid' => $ok, 'needsRehash' => $rehash, 'legacyPlaintext' => false];
        }

        // Aucun repli en clair autorisé à l'exécution : les anciens comptes non hachés doivent être migrés via script CLI.
        return ['valid' => false, 'needsRehash' => false, 'legacyPlaintext' => ($stored !== '')];
    }

    public function sanitizeUser(array $u): array
    {
        $allowedViews = $u['allowedViews'] ?? '[]';
        if (is_string($allowedViews)) {
            $decoded = json_decode($allowedViews, true);
            $allowedViews = is_array($decoded) ? $decoded : [];
        }
        $role = ($u['role'] ?? 'agent') === 'admin' ? 'admin' : 'agent';
        return [
            'id' => $u['id'],
            'username' => $u['username'],
            'email' => $u['email'] ?? '',
            'fullName' => $u['fullName'],
            'role' => $role,
            'allowedViews' => is_array($allowedViews) ? $allowedViews : [],
            'canAccessClosedSessions' => !empty($u['canAccessClosedSessions']),
            'mustChangePassword' => !empty($u['mustChangePassword']),
            'isActive' => isset($u['isActive']) ? !empty($u['isActive']) : true,
            'lastLoginAt' => $u['lastLoginAt'] ?? null,
        ];
    }

    private function buildAttemptKey(string $username): string
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        return hash('sha256', strtolower($ip . '|' . trim($username)));
    }

    private function checkRateLimit(string $key): void
    {
        $st = $this->pdo->prepare("SELECT attempts, lockedUntil FROM loginAttempts WHERE attemptKey = ?");
        $st->execute([$key]);
        $row = $st->fetch(PDO::FETCH_ASSOC);
        if ($row && !empty($row['lockedUntil']) && strtotime($row['lockedUntil']) > time()) {
            $remainingMin = max(1, (int)ceil((strtotime($row['lockedUntil']) - time()) / 60));
            gesimmoJson(429, [
                'message' => "Trop de tentatives de connexion. Réessayez dans {$remainingMin} minute(s)."
            ]);
        }
    }

    private function recordFailedAttempt(string $key): void
    {
        $now = date('Y-m-d H:i:s');
        $st = $this->pdo->prepare("SELECT attempts, firstAttemptAt FROM loginAttempts WHERE attemptKey = ?");
        $st->execute([$key]);
        $row = $st->fetch(PDO::FETCH_ASSOC);

        $attempts = 1;
        $firstAt = $now;
        if ($row && (time() - strtotime($row['firstAttemptAt'])) < self::LOCKOUT_SECONDS) {
            $attempts = (int)$row['attempts'] + 1;
            $firstAt = $row['firstAttemptAt'];
        }

        $lockedUntil = $attempts >= self::MAX_FAILED_ATTEMPTS
            ? date('Y-m-d H:i:s', time() + self::LOCKOUT_SECONDS)
            : null;

        $this->pdo->prepare("REPLACE INTO loginAttempts (attemptKey, attempts, firstAttemptAt, lockedUntil) VALUES (?,?,?,?)")
            ->execute([$key, $attempts, $firstAt, $lockedUntil]);
    }

    private function clearAttempts(string $key): void
    {
        $this->pdo->prepare("DELETE FROM loginAttempts WHERE attemptKey = ?")->execute([$key]);
    }

    public function login(array $input): array
    {
        $username = trim((string)($input['username'] ?? ''));
        $password = (string)($input['password'] ?? '');

        if ($username === '' || $password === '') {
            gesimmoJson(400, ['message' => 'Identifiant et mot de passe requis.']);
        }

        $attemptKey = $this->buildAttemptKey($username);
        $this->checkRateLimit($attemptKey);

        $st = $this->pdo->prepare("SELECT * FROM users WHERE username = ? AND role IN ('admin', 'agent') LIMIT 1");
        $st->execute([$username]);
        $user = $st->fetch(PDO::FETCH_ASSOC);

        if (!$user || (isset($user['isActive']) && !$user['isActive'])) {
            $this->recordFailedAttempt($attemptKey);
            gesimmoJson(401, ['message' => 'Identifiants incorrects.']);
        }

        $check = $this->verifyPassword($password, (string)$user['passwordHash']);
        if (!empty($check['legacyPlaintext'])) {
            gesimmoJson(403, [
                'code' => 'LEGACY_PASSWORD_MIGRATION_REQUIRED',
                'message' => 'Ce compte utilise un ancien format non sécurisé. L\'administrateur doit exécuter scripts/migrate_legacy_passwords.php.'
            ]);
        }
        if (!$check['valid']) {
            $this->recordFailedAttempt($attemptKey);
            gesimmoJson(401, ['message' => 'Identifiants incorrects.']);
        }

        $this->clearAttempts($attemptKey);

        $nowSql = date('Y-m-d H:i:s');
        if ($check['needsRehash']) {
            $newHash = $this->hashPassword($password);
            $this->pdo->prepare("UPDATE users SET passwordHash = ?, updatedAt = ? WHERE id = ?")
                ->execute([$newHash, $nowSql, $user['id']]);
        }
        $this->pdo->prepare("UPDATE users SET lastLoginAt = ? WHERE id = ?")->execute([$nowSql, $user['id']]);
        $user['lastLoginAt'] = $nowSql;

        $rawToken = bin2hex(random_bytes(32));
        $tokenHash = hash('sha256', $rawToken);
        $csrfToken = bin2hex(random_bytes(32));
        $sessionId = gesimmoUuid();
        $expiresAt = date('Y-m-d H:i:s', time() + self::SESSION_TTL_SECONDS);

        $this->pdo->prepare("INSERT INTO authSessions (id, tokenHash, csrfToken, userId, expiresAt, lastActivityAt, ipAddress, userAgent, createdAt) VALUES (?,?,?,?,?,?,?,?,?)")
            ->execute([
                $sessionId,
                $tokenHash,
                $csrfToken,
                $user['id'],
                $expiresAt,
                $nowSql,
                $_SERVER['REMOTE_ADDR'] ?? null,
                substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 250),
                $nowSql
            ]);

        $this->setSessionCookie($rawToken, time() + self::SESSION_TTL_SECONDS);

        return [
            'user' => $this->sanitizeUser($user),
            'csrfToken' => $csrfToken,
        ];
    }

    private function setSessionCookie(string $value, int $expiresTimestamp): void
    {
        $secureCfg = $this->config['COOKIE_SECURE'] ?? 'auto';
        $isSecure = ($secureCfg === true) || ($secureCfg === 'auto' && gesimmoIsHttps());
        $maxAge = max(0, $expiresTimestamp - time());
        $expiresStr = gmdate('D, d M Y H:i:s \G\M\T', $expiresTimestamp);

        if ($isSecure) {
            header(
                sprintf(
                    'Set-Cookie: %s=%s; Expires=%s; Max-Age=%d; Path=/; HttpOnly; Secure; SameSite=None; Partitioned',
                    self::COOKIE_NAME,
                    rawurlencode($value),
                    $expiresStr,
                    $maxAge
                ),
                false
            );
        } else {
            setcookie(self::COOKIE_NAME, $value, [
                'expires' => $expiresTimestamp,
                'path' => '/',
                'secure' => false,
                'httponly' => true,
                'samesite' => 'Lax',
            ]);
        }
    }

    public function getCurrentSession(): ?array
    {
        $rawToken = $_COOKIE[self::COOKIE_NAME] ?? '';
        if ($rawToken === '' || strlen($rawToken) < 32) {
            return null;
        }
        $tokenHash = hash('sha256', $rawToken);
        $st = $this->pdo->prepare("SELECT s.*, u.username, u.fullName, u.email, u.role AS userRole, u.allowedViews, u.canAccessClosedSessions, u.mustChangePassword, u.isActive, u.lastLoginAt
            FROM authSessions s
            INNER JOIN users u ON u.id = s.userId
            WHERE s.tokenHash = ? AND u.role IN ('admin', 'agent') LIMIT 1");
        $st->execute([$tokenHash]);
        $row = $st->fetch(PDO::FETCH_ASSOC);

        if (!$row) {
            return null;
        }

        if (strtotime($row['expiresAt']) <= time() || empty($row['isActive'])) {
            $this->pdo->prepare("DELETE FROM authSessions WHERE id = ?")->execute([$row['id']]);
            $this->setSessionCookie('', time() - 3600);
            return null;
        }

        $this->pdo->prepare("UPDATE authSessions SET lastActivityAt = ? WHERE id = ?")
            ->execute([date('Y-m-d H:i:s'), $row['id']]);

        return $row;
    }

    public function buildSessionUser(array $session): array
    {
        return $this->sanitizeUser([
            'id' => $session['userId'],
            'username' => $session['username'],
            'email' => $session['email'] ?? '',
            'fullName' => $session['fullName'],
            'role' => $session['userRole'],
            'allowedViews' => $session['allowedViews'],
            'canAccessClosedSessions' => $session['canAccessClosedSessions'],
            'mustChangePassword' => !empty($session['mustChangePassword']),
            'isActive' => $session['isActive'],
            'lastLoginAt' => $session['lastLoginAt'] ?? null,
        ]);
    }

    public function requireAuth(): array
    {
        $session = $this->getCurrentSession();
        if (!$session) {
            gesimmoJson(401, ['code' => 'UNAUTHENTICATED', 'message' => 'Session expirée ou non authentifiée.']);
        }
        return $session;
    }

    public function requirePasswordChanged(array $session): void
    {
        if (!empty($session['mustChangePassword'])) {
            gesimmoJson(403, [
                'code' => 'PASSWORD_CHANGE_REQUIRED',
                'message' => 'Changement obligatoire du mot de passe requis avant d\'accéder aux autres fonctionnalités.'
            ]);
        }
    }

    public function requireAdmin(array $session): void
    {
        if (($session['userRole'] ?? '') !== 'admin') {
            gesimmoJson(403, ['code' => 'FORBIDDEN', 'message' => 'Accès refusé : privilèges administrateur requis.']);
        }
    }

    public function getAllowedViews(array $session): array
    {
        $raw = $session['allowedViews'] ?? '[]';
        if (is_string($raw)) {
            $decoded = json_decode($raw, true);
            return is_array($decoded) ? $decoded : [];
        }
        return is_array($raw) ? $raw : [];
    }

    public function hasAnyView(array $session, array $views): bool
    {
        if (($session['userRole'] ?? '') === 'admin') {
            return true;
        }
        $allowed = $this->getAllowedViews($session);
        foreach ($views as $v) {
            if (in_array($v, $allowed, true)) {
                return true;
            }
        }
        return false;
    }

    public function requireAnyView(array $session, array $views, string $message = 'Accès refusé : permissions insuffisantes pour cette opération.'): void
    {
        if (!$this->hasAnyView($session, $views)) {
            gesimmoJson(403, ['code' => 'FORBIDDEN', 'message' => $message]);
        }
    }

    public function canAccessClosedSessions(array $session): bool
    {
        return ($session['userRole'] ?? '') === 'admin' || !empty($session['canAccessClosedSessions']);
    }

    public function requireCsrf(array $session): void
    {
        $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
        if ($headerToken === '' || !hash_equals((string)$session['csrfToken'], $headerToken)) {
            gesimmoJson(403, ['code' => 'CSRF_INVALID', 'message' => 'Jeton de sécurité CSRF invalide ou manquant.']);
        }
    }

    public function setupInitialAdmin(array $input = []): array
    {
        $fullName = trim((string)($input['fullName'] ?? ''));
        $email = trim((string)($input['email'] ?? ''));
        $username = trim((string)($input['username'] ?? ''));
        $password = (string)($input['password'] ?? '');
        $confirmPassword = (string)($input['confirmPassword'] ?? '');

        if (mb_strlen($fullName) < 2 || mb_strlen($fullName) > 100) {
            gesimmoJson(400, ['message' => 'Le nom et prénom complets (2 caractères minimum) sont obligatoires.']);
        }
        if ($email === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 150) {
            gesimmoJson(400, ['message' => 'Veuillez saisir une adresse e-mail valide.']);
        }
        if (!preg_match('/^[a-zA-Z0-9_.-]{3,50}$/', $username)) {
            gesimmoJson(400, ['message' => "L'identifiant de connexion doit contenir entre 3 et 50 caractères alphanumériques (ou _, ., -)."]);
        }
        if (strlen($password) < self::MIN_PASSWORD_LENGTH) {
            gesimmoJson(400, ['message' => 'Le mot de passe doit contenir au moins ' . self::MIN_PASSWORD_LENGTH . ' caractères.']);
        }
        if ($confirmPassword === '' || !hash_equals($password, $confirmPassword)) {
            gesimmoJson(400, ['message' => 'La confirmation du mot de passe ne correspond pas.']);
        }

        $this->pdo->beginTransaction();
        try {
            $count = (int)$this->pdo->query("SELECT COUNT(*) FROM users FOR UPDATE")->fetchColumn();
            if ($count > 0) {
                $this->pdo->rollBack();
                gesimmoJson(403, [
                    'code' => 'ADMIN_ALREADY_INITIALIZED',
                    'message' => "L'initialisation du premier administrateur est déjà terminée et définitivement verrouillée."
                ]);
            }

            $userId = gesimmoUuid();
            $hash = $this->hashPassword($password);
            $nowSql = date('Y-m-d H:i:s');
            $allViews = json_encode([
                'dashboard', 'owners', 'properties', 'tenants', 'recovery',
                'encaissements', 'ownerPayments', 'preFinancing', 'reports',
                'agencyAccounting', 'operationJournal', 'documents', 'whatsappCampaigns',
                'users', 'help',
                'viewCommissions', 'viewTotalExpenses', 'viewTotalCommissions',
                'viewNetBalance', 'viewOperations'
            ]);

            $this->pdo->prepare(
                "INSERT INTO users (id, username, email, passwordHash, fullName, role, allowedViews, canAccessClosedSessions, mustChangePassword, isActive, createdAt, updatedAt)
                 VALUES (?,?,?,?,?,?,?,?,0,1,?,?)"
            )->execute([$userId, $username, $email, $hash, $fullName, 'admin', $allViews, 1, $nowSql, $nowSql]);

            $this->pdo->commit();

            return [
                'success' => true,
                'message' => 'Compte administrateur initial créé avec succès.',
                'user' => [
                    'id' => $userId,
                    'username' => $username,
                    'email' => $email,
                    'fullName' => $fullName,
                    'role' => 'admin',
                    'mustChangePassword' => false,
                ],
            ];
        } catch (\Throwable $e) {
            if ($this->pdo->inTransaction()) {
                $this->pdo->rollBack();
            }
            throw $e;
        }
    }

    public function changePassword(array $session, array $input): void
    {
        $currentPassword = (string)($input['currentPassword'] ?? '');
        $newPassword = (string)($input['newPassword'] ?? '');
        if ($currentPassword === '' || strlen($newPassword) < self::MIN_PASSWORD_LENGTH) {
            gesimmoJson(400, ['message' => 'Le mot de passe actuel et un nouveau mot de passe (' . self::MIN_PASSWORD_LENGTH . ' caractères minimum) sont requis.']);
        }
        if (hash_equals($currentPassword, $newPassword)) {
            gesimmoJson(400, ['message' => 'Le nouveau mot de passe doit être différent de l\'ancien mot de passe.']);
        }

        $st = $this->pdo->prepare("SELECT id, passwordHash FROM users WHERE id = ? LIMIT 1");
        $st->execute([$session['userId']]);
        $user = $st->fetch(PDO::FETCH_ASSOC);
        if (!$user) {
            gesimmoJson(404, ['message' => 'Utilisateur introuvable.']);
        }

        $check = $this->verifyPassword($currentPassword, (string)$user['passwordHash']);
        if (!$check['valid']) {
            gesimmoJson(400, ['message' => 'Mot de passe actuel incorrect.']);
        }

        $newHash = $this->hashPassword($newPassword);
        $this->pdo->prepare("UPDATE users SET passwordHash = ?, mustChangePassword = 0, updatedAt = ? WHERE id = ?")
            ->execute([$newHash, date('Y-m-d H:i:s'), $user['id']]);
        $this->pdo->prepare("DELETE FROM authSessions WHERE userId = ? AND id != ?")
            ->execute([$user['id'], $session['id']]);
    }

    public function logout(?array $session): void
    {
        if ($session) {
            $this->pdo->prepare("DELETE FROM authSessions WHERE id = ?")->execute([$session['id']]);
        }
        $this->setSessionCookie('', time() - 3600);
    }
}
