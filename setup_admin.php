<?php
/**
 * Script CLI d'installation initiale sécurisée du compte Administrateur GESIMMO Pro (MySQL/PDO)
 * Usage : php scripts/setup_admin.php
 * - Ne s'exécute que si aucun utilisateur (ou aucun admin) n'existe encore.
 * - Génère un mot de passe aléatoire unique (14 caractères).
 * - Stocke uniquement son condensat bcrypt (cost 11) avec mustChangePassword = 1.
 * - Affiche le mot de passe temporaire une seule fois dans le terminal sans l'écrire dans aucun fichier.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Accès interdit hors ligne de commande (CLI).\n");
}

require_once __DIR__ . '/../config/bootstrap.php';

function generateStrongPassword(int $length = 14): string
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
    fwrite(STDERR, "Erreur : configurez config/config.local.php ou les variables d'environnement DB_* avant d'exécuter ce script.\n");
    exit(1);
}

$dsn = sprintf('mysql:host=%s;dbname=%s;charset=%s', $config['DB_HOST'], $config['DB_NAME'], $config['DB_CHARSET'] ?: 'utf8mb4');
$pdo = new PDO($dsn, $config['DB_USER'], (string)$config['DB_PASS'], [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
]);

$count = (int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn();
if ($count > 0) {
    fwrite(STDERR, "Installation déjà initialisée ({$count} utilisateur(s) existant(s)). Utilisez scripts/recover_admin.php en cas de perte d'accès.\n");
    exit(1);
}

$username = 'admin';
$tempPassword = generateStrongPassword(14);
$hash = password_hash($tempPassword, PASSWORD_BCRYPT, ['cost' => 11]);
$now = date('Y-m-d H:i:s');
$allViews = json_encode([
    'dashboard', 'owners', 'properties', 'tenants', 'recovery',
    'encaissements', 'ownerPayments', 'preFinancing', 'reports',
    'agencyAccounting', 'operationJournal', 'documents', 'users', 'help',
    'viewCommissions', 'viewTotalExpenses', 'viewTotalCommissions',
    'viewNetBalance', 'viewOperations'
]);

$st = $pdo->prepare("INSERT INTO users (id, username, email, passwordHash, fullName, role, allowedViews, canAccessClosedSessions, mustChangePassword, isActive, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,1,1,?,?)");
$st->execute([
    gesimmoUuid(),
    $username,
    '',
    $hash,
    'Administrateur',
    'admin',
    $allViews,
    1,
    $now,
    $now,
]);

echo "=== INITIALISATION SÉCURISÉE GESIMMO PRO ===\n";
echo "Identifiant administrateur : {$username}\n";
echo "Mot de passe initial unique : {$tempPassword}\n";
echo "IMPORTANT : Ce mot de passe n'est stocké nulle part en clair.\n";
echo "Notez-le maintenant : un changement obligatoire (10 caractères min.) vous sera imposé dès la première connexion.\n";
