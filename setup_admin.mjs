import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

const DB_PATH = path.resolve(process.cwd(), 'db.json');

function generateStrongPassword(length = 14) {
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnopqrstuvwxyz';
  const digits = '23456789';
  const symbols = '!@#$%&*?-_+=';
  const all = upper + lower + digits + symbols;

  const chars = [
    upper[crypto.randomInt(0, upper.length)],
    lower[crypto.randomInt(0, lower.length)],
    digits[crypto.randomInt(0, digits.length)],
    symbols[crypto.randomInt(0, symbols.length)],
  ];
  while (chars.length < length) {
    chars.push(all[crypto.randomInt(0, all.length)]);
  }
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

function hashPasswordScrypt(plain) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64, { N: 16384, r: 8, p: 1 }).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

if (!fs.existsSync(DB_PATH)) {
  console.error('db.json introuvable.');
  process.exit(1);
}

const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
if (!Array.isArray(db.users)) db.users = [];

if (db.users.length > 0) {
  console.error(`Installation déjà initialisée (${db.users.length} utilisateur(s)). Utilisez scripts/recover_admin.mjs en cas de besoin.`);
  process.exit(1);
}

const tempPassword = generateStrongPassword(14);
const now = new Date().toISOString();

db.users.push({
  id: crypto.randomUUID(),
  username: 'admin',
  email: '',
  passwordHash: hashPasswordScrypt(tempPassword),
  fullName: 'Administrateur',
  role: 'admin',
  allowedViews: [
    'dashboard', 'owners', 'properties', 'tenants', 'recovery',
    'encaissements', 'ownerPayments', 'preFinancing', 'reports',
    'agencyAccounting', 'operationJournal', 'documents', 'users', 'help',
    'viewCommissions', 'viewTotalExpenses', 'viewTotalCommissions',
    'viewNetBalance', 'viewOperations',
  ],
  canAccessClosedSessions: true,
  mustChangePassword: true,
  isActive: true,
  createdAt: now,
  updatedAt: now,
});

fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), 'utf-8');

console.log('=== INITIALISATION SÉCURISÉE GESIMMO PRO (Node.js) ===');
console.log('Identifiant administrateur : admin');
console.log(`Mot de passe initial unique : ${tempPassword}`);
console.log('IMPORTANT : Changement obligatoire (10 caractères min.) imposé dès la première connexion.');
