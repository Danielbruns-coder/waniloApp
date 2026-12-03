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

function isStandardScryptHash(stored) {
  return typeof stored === 'string' && stored.startsWith('scrypt$') && stored.split('$').length === 3;
}

if (!fs.existsSync(DB_PATH)) {
  console.error('db.json introuvable.');
  process.exit(1);
}

const db = JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
if (!Array.isArray(db.users)) db.users = [];

let migrated = 0;
let alreadyHashed = 0;
const now = new Date().toISOString();

for (const user of db.users) {
  const stored = String(user.passwordHash || '');
  if (isStandardScryptHash(stored)) {
    alreadyHashed++;
    continue;
  }

  const isWeak = !stored || stored.length < 10 || stored.toLowerCase() === String(user.username || '').toLowerCase();
  const plainToHash = isWeak ? generateStrongPassword(14) : stored;

  user.passwordHash = hashPasswordScrypt(plainToHash);
  user.mustChangePassword = true;
  user.updatedAt = now;
  migrated++;

  if (Array.isArray(db.authSessions)) {
    db.authSessions = db.authSessions.filter((s) => s.userId !== user.id);
  }

  if (isWeak) {
    console.log(`[MIGRÉ + RÉINITIALISÉ] ${user.username} -> mot de passe temporaire : ${plainToHash}`);
  } else {
    console.log(`[MIGRÉ] ${user.username} -> haché en scrypt (changement obligatoire activé).`);
  }
}

fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2), 'utf-8');
console.log(`Migration terminée : ${migrated} compte(s) migré(s), ${alreadyHashed} déjà haché(s).`);
