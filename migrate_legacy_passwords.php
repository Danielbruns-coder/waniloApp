<?php
/**
 * Script CLI idempotent de migration des anciens mots de passe en clair (MySQL/PDO)
 * Usage : php scripts/migrate_legacy_passwords.php
 * - Parcourt tous les utilisateurs en base.
 * - Tout mot de passe déjà haché (bcrypt/argon2) est laissé intact.
 * - Tout mot de passe en clair hérité :
 *   - S'il est faible (< 10 caractères ou identique à l'identifiant), est remplacé par un mot de passe aléatoire de 14 caractères
 *     avec mustChangePassword = 1 (et le mot de passe temporaire est affiché une seule fois dans le terminal).
 *   - Sinon, est immédiatement haché en bcrypt (cost 11) avec mustChangePassword = 1 si non encore modifié.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Accès interdit hors ligne de commande (CLI).\n");
}

require_once __DIR__ . '/../config/bootstrap.php';

function isStandardHash(string $stored): bool
{
    $info = password_get_info($stored);
    return !empty($info['algo']);
}

function generateMigrationPassword(int $length = 14): string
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

$config = gesimmoLoadConfig();
if (empty($config['DB_HOST']) || empty($config['DB_NAME']) || empty($config['DB_USER'])) {
    fwrite(STDERR, "Erreur : configurez config/config.local.php ou DB_* avant d'exécuter ce script.\n");
    exit(1);
}

$dsn = sprintf('mysql:host=%s;dbname=%s;charset=%s', $config['DB_HOST'], $config['DB_NAME'], $config['DB_CHARSET'] ?: 'utf8mb4');
$pdo = new PDO($dsn, $config['DB_USER'], (string)$config['DB_PASS'], [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);

$rows = $pdo->query("SELECT id, username, passwordHash, role FROM users")->fetchAll();
$migrated = 0;
$alreadyHashed = 0;
$now = date('Y-m-d H:i:s');

foreach ($rows as $u) {
    $stored = (string)($u['passwordHash'] ?? '');
    if ($stored !== '' && isStandardHash($stored)) {
        $alreadyHashed++;
        continue;
    }

    $isWeak = ($stored === '' || strlen($stored) < 10 || strcasecmp($stored, (string)$u['username']) === 0);
    $plainToHash = $isWeak ? generateMigrationPassword(14) : $stored;
    $newHash = password_hash($plainToHash, PASSWORD_BCRYPT, ['cost' => 11]);

    $pdo->prepare("UPDATE users SET passwordHash = ?, mustChangePassword = 1, updatedAt = ? WHERE id = ?")
        ->execute([$newHash, $now, $u['id']]);
    $pdo->prepare("DELETE FROM authSessions WHERE userId = ?")->execute([$u['id']]);
    $migrated++;

    if ($isWeak) {
        echo "[MIGRÉ + RÉINITIALISÉ] Utilisateur '{$u['username']}' ({$u['role']}) -> mot de passe temporaire : {$plainToHash}\n";
    } else {
        echo "[MIGRÉ] Utilisateur '{$u['username']}' ({$u['role']}) -> mot de passe existant haché en bcrypt (changement obligatoire activé).\n";
    }
}

echo "Migration terminée : {$migrated} compte(s) migré(s), {$alreadyHashed} compte(s) déjà haché(s).\n";
