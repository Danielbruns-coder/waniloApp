<?php
/**
 * Script CLI de récupération sécurisée du compte Administrateur GESIMMO Pro (MySQL/PDO)
 * Usage : php scripts/recover_admin.php [username]
 * - Génère un nouveau mot de passe aléatoire de 14 caractères.
 * - Réactive le compte, impose mustChangePassword = 1, purge ses sessions actives et déverrouille loginAttempts.
 * - N'enregistre jamais le mot de passe en clair.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Accès interdit hors ligne de commande (CLI).\n");
}

require_once __DIR__ . '/../config/bootstrap.php';

function generateRecoveryPassword(int $length = 14): string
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

$targetUsername = trim((string)($argv[1] ?? 'admin'));
if ($targetUsername === '') {
    $targetUsername = 'admin';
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

$st = $pdo->prepare("SELECT id, username, role FROM users WHERE username = ? LIMIT 1");
$st->execute([$targetUsername]);
$user = $st->fetch();

if (!$user) {
    $stAdmin = $pdo->query("SELECT id, username, role FROM users WHERE role = 'admin' ORDER BY createdAt ASC LIMIT 1");
    $user = $stAdmin->fetch();
}

if (!$user) {
    fwrite(STDERR, "Aucun compte administrateur trouvé. Exécutez php scripts/setup_admin.php.\n");
    exit(1);
}

$tempPassword = generateRecoveryPassword(14);
$hash = password_hash($tempPassword, PASSWORD_BCRYPT, ['cost' => 11]);
$now = date('Y-m-d H:i:s');

$pdo->prepare("UPDATE users SET passwordHash = ?, mustChangePassword = 1, isActive = 1, updatedAt = ? WHERE id = ?")
    ->execute([$hash, $now, $user['id']]);
$pdo->prepare("DELETE FROM authSessions WHERE userId = ?")->execute([$user['id']]);
$pdo->exec("DELETE FROM loginAttempts");

echo "=== RÉCUPÉRATION SÉCURISÉE ADMINISTRATEUR GESIMMO PRO ===\n";
echo "Compte réinitialisé : {$user['username']}\n";
echo "Nouveau mot de passe temporaire : {$tempPassword}\n";
echo "Sessions existantes révoquées et verrouillages anti-brute-force levés.\n";
echo "Un changement obligatoire (10 caractères min.) sera demandé dès la prochaine connexion.\n";
