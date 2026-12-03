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

const targetUsername = (process.argv[2] || 'admin').trim();
const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
if (!Array.isArray(db.users)) db.users = [];

let user = db.users.find((u) => u.username === targetUsername) || db.users.find((u) => u.role === 'admin');
if (!user) {
  console.error('Aucun administrateur trouvé. Exécutez node scripts/setup_admin.mjs.');
  process.exit(1);
}

const tempPassword = generateStrongPassword(14);
user.passwordHash = hashPasswordScrypt(tempPassword);
user.mustChangePassword = true;
user.isActive = true;
user.updatedAt = new Date().toISOString();

if (Array.isArray(db.authSessions)) {
  db.authSessions = db.authSessions.filter((s) => s.userId !== user.id);
}
db.loginAttempts = [];

fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), 'utf-8');

console.log('=== RÉCUPÉRATION SÉCURISÉE ADMINISTRATEUR GESIMMO PRO (Node.js) ===');
console.log(`Compte réinitialisé : ${user.username}`);
console.log(`Nouveau mot de passe temporaire : ${tempPassword}`);
console.log('Sessions révoquées et changement obligatoire (10 caractères min.) activé.');
