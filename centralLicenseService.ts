import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

export const CENTRAL_MODULE_CODES = [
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
] as const;

export type CentralModuleCode = (typeof CENTRAL_MODULE_CODES)[number];

export interface CentralSupportInfo {
  company: string;
  phones: string;
  email: string;
  website: string;
}

export interface LocalLicenseState {
  installationUuid: string;
  apiToken: string;
  installKind: 'new' | 'legacy';
  registeredCentrally: boolean;
  transitionStartedAt: string | null;
  transitionEndsAt: string | null;
  installationStatus: 'pending' | 'active' | 'suspended' | 'revoked';
  licenseKey: string;
  licenseStatus: 'pending_activation' | 'active' | 'suspended' | 'expired';
  planName: string;
  expiresAt: string | null;
  offlineGraceHours: number;
  offlineGraceUntil: string | null;
  lastSyncAt: string | null;
  lastVerifiedAt: string | null;
  lastSyncError: string | null;
  suspensionReason: string | null;
  allowedModules: Record<string, 'active' | 'suspended'>;
  signedPayloadJson: string | null;
  payloadSignature: string | null;
  support: CentralSupportInfo;
  cachedPublicKey?: string;
  cachedKeyId?: string;
  updatedAt: string;
}

export interface EvaluatedLicenseStatus {
  installationUuid: string;
  installKind: 'new' | 'legacy';
  registeredCentrally: boolean;
  installationStatus: string;
  licenseKey: string;
  licenseStatus: string;
  planName: string;
  expiresAt: string | null;
  transitionEndsAt: string | null;
  offlineGraceHours: number;
  offlineGraceUntil: string | null;
  lastSyncAt: string | null;
  lastVerifiedAt: string | null;
  lastSyncError: string | null;
  localKeyId?: string | null;
  mode: 'online' | 'offline_grace' | 'legacy_transition' | 'preview_local';
  blocked: boolean;
  blockCode: string | null;
  message: string;
  modules: Record<string, 'active' | 'suspended'>;
  support: CentralSupportInfo;
  appVersion: string;
}

export const SUPPORT_DEFAULT: CentralSupportInfo = {
  company: 'Alliance Informatique',
  phones: '+229 01 69 43 34 31 / +229 01 94 98 51 00 / +229 01 68 00 54 36',
  email: 'contact@allianceinformatique.net',
  website: 'https://allianceinformatique.net',
};

export function defaultModulesMap(status: 'active' | 'suspended' = 'active'): Record<string, 'active' | 'suspended'> {
  const out: Record<string, 'active' | 'suspended'> = {};
  for (const code of CENTRAL_MODULE_CODES) {
    out[code] = status;
  }
  return out;
}

export function normalizePem(pem: string, fallbackHeader = 'PUBLIC KEY'): string {
  const raw = String(pem || '').trim();
  if (!raw) return '';
  const unescaped = raw.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  const blockMatch = unescaped.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/);
  if (blockMatch) {
    const label = blockMatch[1].trim();
    const body = blockMatch[2].replace(/\s+/g, '');
    if (!body) return '';
    const wrapped = (body.match(/.{1,64}/g) || []).join('\n');
    return `-----BEGIN ${label}-----\n${wrapped}\n-----END ${label}-----\n`;
  }

  const clean = unescaped.replace(/\s+/g, '');
  if (clean && /^[A-Za-z0-9+/=]+$/.test(clean) && clean.length > 64) {
    const wrapped = (clean.match(/.{1,64}/g) || []).join('\n');
    return `-----BEGIN ${fallbackHeader}-----\n${wrapped}\n-----END ${fallbackHeader}-----\n`;
  }

  return unescaped;
}

export function computeKeyId(publicKeyPem: string): string {
  const normalized = normalizePem(publicKeyPem, 'PUBLIC KEY');
  if (!normalized) return '';
  try {
    const keyObj = crypto.createPublicKey(normalized);
    const der = keyObj.export({ type: 'spki', format: 'der' }) as Buffer;
    return crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
  } catch {
    const match = normalized.match(/-----BEGIN PUBLIC KEY-----\s*([\s\S]*?)\s*-----END PUBLIC KEY-----/);
    if (match) {
      const b64 = match[1].replace(/\s+/g, '');
      const der = Buffer.from(b64, 'base64');
      if (der.length > 0) {
        return crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
      }
    }
    return crypto.createHash('sha256').update(normalized.trim(), 'utf8').digest('hex').slice(0, 16);
  }
}

export function decodeSignatureB64(signatureB64: string): Buffer | null {
  const clean = String(signatureB64 || '').trim().replace(/\s+/g, '');
  if (!clean) return null;
  if (/^[A-Za-z0-9+/]+={0,2}$/.test(clean) && clean.length % 4 === 0) {
    const buf = Buffer.from(clean, 'base64');
    return buf.length > 0 ? buf : null;
  }
  if (/^[A-Za-z0-9\-_]+={0,2}$/.test(clean)) {
    let b64 = clean.replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4;
    if (pad > 0) b64 += '='.repeat(4 - pad);
    const buf = Buffer.from(b64, 'base64');
    return buf.length > 0 ? buf : null;
  }
  return null;
}

/**
 * Canonical JSON serialization matching PHP CryptoService::canonicalJson()
 */
export function canonicalizeValue(value: any): any {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, any> = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      sorted[key] = canonicalizeValue(value[key]);
    }
    return sorted;
  }
  return value;
}

export function canonicalJson(value: any): string {
  return JSON.stringify(canonicalizeValue(value));
}

export function verifyRsaSignature(payload: any, signatureB64: string, publicKeyPem: string): boolean {
  const normalizedPem = normalizePem(publicKeyPem, 'PUBLIC KEY');
  const sigBuf = decodeSignatureB64(signatureB64);
  if (!normalizedPem || !sigBuf) return false;
  try {
    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(canonicalJson(payload), 'utf8');
    verifier.end();
    return verifier.verify(normalizedPem, sigBuf);
  } catch {
    return false;
  }
}

export interface CentralLicenseConfig {
  centralApiUrl?: string;
  publicKeyPem?: string;
  publicKeyPreviousPem?: string;
  appVersion?: string;
  syncIntervalSeconds?: number;
  defaultOfflineGraceHours?: number;
  legacyTransitionDays?: number;
}

export class CentralLicenseNodeService {
  private rootDir: string;
  private configOverride: CentralLicenseConfig;

  constructor(rootDir: string, configOverride: CentralLicenseConfig = {}) {
    this.rootDir = rootDir;
    this.configOverride = configOverride;
  }

  private getConfig(): Required<CentralLicenseConfig> {
    const centralApiUrl = (
      this.configOverride.centralApiUrl ??
      process.env.GESIMMO_CENTRAL_API_URL ??
      ''
    ).trim();

    let publicKeyPem = normalizePem(
      this.configOverride.publicKeyPem ?? process.env.GESIMMO_CENTRAL_PUBLIC_KEY ?? '',
      'PUBLIC KEY'
    );

    const publicKeyPreviousPem = normalizePem(
      this.configOverride.publicKeyPreviousPem ?? process.env.GESIMMO_CENTRAL_PUBLIC_KEY_PREVIOUS ?? '',
      'PUBLIC KEY'
    );

    const keyPath = process.env.GESIMMO_CENTRAL_PUBLIC_KEY_PATH;
    if (!publicKeyPem && keyPath && fs.existsSync(keyPath)) {
      publicKeyPem = normalizePem(fs.readFileSync(keyPath, 'utf8'), 'PUBLIC KEY');
    }

    return {
      centralApiUrl,
      publicKeyPem,
      publicKeyPreviousPem,
      appVersion: this.configOverride.appVersion || process.env.GESIMMO_APP_VERSION || '1.1.0',
      syncIntervalSeconds: this.configOverride.syncIntervalSeconds ?? 900,
      defaultOfflineGraceHours: this.configOverride.defaultOfflineGraceHours ?? 168,
      legacyTransitionDays: this.configOverride.legacyTransitionDays ?? 30,
    };
  }

  public isCentralEnforcementActive(): boolean {
    const cfg = this.getConfig();
    return Boolean(cfg.centralApiUrl);
  }

  private detectExistingInstallation(db: any): boolean {
    for (const key of ['users', 'owners', 'properties', 'tenants', 'payments']) {
      if (Array.isArray(db[key]) && db[key].length > 0) {
        return true;
      }
    }
    return false;
  }

  private getInstallationFilePath(): string {
    return path.join(this.rootDir, 'config', 'installation.json');
  }

  private readInstallationFile(): any | null {
    try {
      const p = this.getInstallationFilePath();
      if (!fs.existsSync(p)) return null;
      return JSON.parse(fs.readFileSync(p, 'utf8'));
    } catch {
      return null;
    }
  }

  private writeInstallationFile(data: Record<string, any>) {
    try {
      const p = this.getInstallationFilePath();
      const dir = path.dirname(p);
      if (fs.existsSync(dir)) {
        fs.writeFileSync(p, JSON.stringify(data, null, 2), 'utf8');
      }
    } catch {
      // Ignore non-writable installation.json in preview
    }
  }

  private getActiveLocalKeyId(state?: LocalLicenseState): string {
    const cfg = this.getConfig();
    const candidate = cfg.publicKeyPem || normalizePem(state?.cachedPublicKey || '', 'PUBLIC KEY');
    return candidate ? computeKeyId(candidate) : '';
  }

  public ensureLocalState(db: any): { state: LocalLicenseState; changed: boolean } {
    const cfg = this.getConfig();
    if (db.agencyLicenseState && typeof db.agencyLicenseState === 'object' && db.agencyLicenseState.installationUuid) {
      const state = db.agencyLicenseState as LocalLicenseState;
      if (!state.allowedModules || typeof state.allowedModules !== 'object') {
        state.allowedModules = defaultModulesMap('active');
      }
      if (!state.support || !state.support.company) {
        state.support = { ...SUPPORT_DEFAULT };
      }
      return { state, changed: false };
    }

    const fileSeed = this.readInstallationFile();
    const uuid = String(fileSeed?.installationUuid || crypto.randomUUID());
    const apiToken = String(fileSeed?.apiToken || crypto.randomBytes(32).toString('hex'));
    const isExisting = this.detectExistingInstallation(db);
    const installKind: 'new' | 'legacy' = isExisting ? 'legacy' : 'new';
    const nowIso = new Date().toISOString();
    const transitionEndsAt = isExisting
      ? new Date(Date.now() + cfg.legacyTransitionDays * 86400 * 1000).toISOString()
      : null;

    const initialPub = cfg.publicKeyPem || normalizePem(String(fileSeed?.cachedPublicKey || ''), 'PUBLIC KEY');
    const initialKeyId = initialPub ? computeKeyId(initialPub) : '';

    const initialState: LocalLicenseState = {
      installationUuid: uuid,
      apiToken,
      installKind,
      registeredCentrally: false,
      transitionStartedAt: isExisting ? nowIso : null,
      transitionEndsAt,
      installationStatus: isExisting ? 'active' : 'pending',
      licenseKey: '',
      licenseStatus: isExisting ? 'active' : 'pending_activation',
      planName: '',
      expiresAt: null,
      offlineGraceHours: cfg.defaultOfflineGraceHours,
      offlineGraceUntil: null,
      lastSyncAt: null,
      lastVerifiedAt: null,
      lastSyncError: null,
      suspensionReason: null,
      allowedModules: defaultModulesMap('active'),
      signedPayloadJson: null,
      payloadSignature: null,
      support: { ...SUPPORT_DEFAULT },
      cachedPublicKey: initialPub,
      cachedKeyId: initialKeyId,
      updatedAt: nowIso,
    };

    db.agencyLicenseState = initialState;
    this.writeInstallationFile({
      installationUuid: uuid,
      apiToken,
      installKind,
      createdAt: nowIso,
      cachedPublicKey: initialPub,
      cachedKeyId: initialKeyId,
    });

    return { state: initialState, changed: true };
  }

  private buildServerFingerprint(): string {
    return crypto
      .createHash('sha256')
      .update(`${this.rootDir}|node-preview|${process.env.HOSTNAME || 'localhost'}`)
      .digest('hex');
  }

  private async fetchCentralJson(
    endpoint: string,
    method: 'GET' | 'POST',
    body?: any,
    headers: Record<string, string> = {}
  ): Promise<{ ok: boolean; status: number; data: any; error: string }> {
    const cfg = this.getConfig();
    const base = cfg.centralApiUrl.replace(/\/+$/, '') + '/';
    const url = base + endpoint.replace(/^\/+/, '');
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try {
      const reqHeaders: Record<string, string> = {
        Accept: 'application/json',
        ...headers,
      };
      if (method !== 'GET') {
        reqHeaders['Content-Type'] = 'application/json';
      }
      const resp = await fetch(url, {
        method,
        headers: reqHeaders,
        body: method !== 'GET' && body !== undefined ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });
      const text = await resp.text();
      let parsed: any = null;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = null;
      }
      return {
        ok: resp.ok && parsed !== null,
        status: resp.status,
        data: parsed,
        error: resp.ok ? '' : parsed?.message || `HTTP ${resp.status}`,
      };
    } catch (err: any) {
      return {
        ok: false,
        status: 0,
        data: null,
        error: err?.message || 'Serveur central injoignable',
      };
    } finally {
      clearTimeout(timeout);
    }
  }

  private async fetchCentralPublicKeyInfo(): Promise<{ ok: boolean; pem: string; keyId: string }> {
    const res = await this.fetchCentralJson('public-key', 'GET');
    if (res.ok && res.data?.publicKey) {
      const pem = normalizePem(String(res.data.publicKey), 'PUBLIC KEY');
      const keyId = res.data.keyId ? String(res.data.keyId) : computeKeyId(pem);
      return { ok: Boolean(pem), pem, keyId };
    }
    return { ok: false, pem: '', keyId: '' };
  }

  private async verifyAndApplySignedResponse(
    state: LocalLicenseState,
    data: any,
    expectedNonce: string
  ): Promise<{ ok: boolean; reason?: string; step?: string; localKeyId?: string; serverKeyId?: string }> {
    if (!data?.payload || !data?.signature) {
      return { ok: false, step: 'missing_envelope', reason: 'Réponse centrale incomplète (signature absente).' };
    }
    const payload = data.payload;
    if (payload.installationUuid && payload.installationUuid !== state.installationUuid) {
      return { ok: false, step: 'verify_uuid', reason: 'UUID installation incohérent dans la réponse signée.' };
    }
    if (expectedNonce && payload.nonce !== expectedNonce) {
      return { ok: false, step: 'verify_nonce', reason: 'Jeton de vérification (nonce) invalide dans la réponse centrale.' };
    }

    const sigStr = String(data.signature);
    if (!decodeSignatureB64(sigStr)) {
      return { ok: false, step: 'decode_signature', reason: 'Format de signature Base64 invalide dans la réponse centrale.' };
    }

    const serverEnvelopeKeyId = String(data.keyId || '');
    const cfg = this.getConfig();
    const pinnedEntries: Array<{ source: string; pem: string; keyId: string }> = [];
    if (cfg.publicKeyPem) {
      pinnedEntries.push({ source: 'pinned_primary', pem: cfg.publicKeyPem, keyId: computeKeyId(cfg.publicKeyPem) });
    }
    if (cfg.publicKeyPreviousPem && cfg.publicKeyPreviousPem !== cfg.publicKeyPem) {
      pinnedEntries.push({ source: 'pinned_previous', pem: cfg.publicKeyPreviousPem, keyId: computeKeyId(cfg.publicKeyPreviousPem) });
    }

    let matchedKeyId = '';
    if (pinnedEntries.length > 0) {
      const primaryKeyId = pinnedEntries[0].keyId;
      let validPemCount = 0;
      for (const entry of pinnedEntries) {
        try {
          crypto.createPublicKey(entry.pem);
          validPemCount++;
        } catch {
          continue;
        }
        if (verifyRsaSignature(payload, sigStr, entry.pem)) {
          matchedKeyId = entry.keyId;
          break;
        }
      }
      if (validPemCount === 0) {
        return {
          ok: false,
          step: 'parse_public_key',
          localKeyId: primaryKeyId,
          serverKeyId: serverEnvelopeKeyId,
          reason: 'Clé publique centrale épinglée invalide ou mal formatée.',
        };
      }
      if (!matchedKeyId) {
        let diagServerKeyId = serverEnvelopeKeyId;
        if (!diagServerKeyId) {
          const remoteInfo = await this.fetchCentralPublicKeyInfo();
          if (remoteInfo.keyId) diagServerKeyId = remoteInfo.keyId;
        }
        if (diagServerKeyId && diagServerKeyId !== primaryKeyId) {
          return {
            ok: false,
            step: 'key_mismatch',
            localKeyId: primaryKeyId,
            serverKeyId: diagServerKeyId,
            reason: `Signature cryptographique centrale invalide : la clé publique locale (keyId: ${primaryKeyId}) ne correspond pas à la clé du serveur central (keyId: ${diagServerKeyId}).`,
          };
        }
        return {
          ok: false,
          step: 'verify_signature',
          localKeyId: primaryKeyId,
          serverKeyId: diagServerKeyId,
          reason: `Signature cryptographique RSA-SHA256 invalide avec la clé publique locale (keyId: ${primaryKeyId}).`,
        };
      }
    } else {
      // Auto-découverte / rafraîchissement HTTPS uniquement si aucune clé n'est épinglée
      const cachedPem = normalizePem(state.cachedPublicKey || '', 'PUBLIC KEY');
      const cachedKeyId = cachedPem ? computeKeyId(cachedPem) : '';
      if (cachedPem && (!serverEnvelopeKeyId || cachedKeyId === serverEnvelopeKeyId)) {
        if (verifyRsaSignature(payload, sigStr, cachedPem)) {
          matchedKeyId = cachedKeyId;
        }
      }
      if (!matchedKeyId) {
        const remote = await this.fetchCentralPublicKeyInfo();
        if (!remote.ok || !remote.pem) {
          return {
            ok: false,
            step: 'fetch_public_key',
            localKeyId: cachedKeyId,
            serverKeyId: serverEnvelopeKeyId,
            reason: 'Impossible de récupérer une clé publique RSA valide depuis /api/public-key.',
          };
        }
        try {
          crypto.createPublicKey(remote.pem);
        } catch {
          return {
            ok: false,
            step: 'parse_public_key',
            localKeyId: remote.keyId,
            serverKeyId: serverEnvelopeKeyId || remote.keyId,
            reason: 'La clé publique retournée par /api/public-key est invalide.',
          };
        }
        if (!verifyRsaSignature(payload, sigStr, remote.pem)) {
          return {
            ok: false,
            step: serverEnvelopeKeyId && remote.keyId !== serverEnvelopeKeyId ? 'key_mismatch' : 'verify_signature',
            localKeyId: remote.keyId,
            serverKeyId: serverEnvelopeKeyId || remote.keyId,
            reason: `Signature cryptographique RSA-SHA256 invalide (keyId local: ${remote.keyId}${serverEnvelopeKeyId ? `, serveur: ${serverEnvelopeKeyId}` : ''}).`,
          };
        }
        state.cachedPublicKey = remote.pem;
        state.cachedKeyId = remote.keyId;
        matchedKeyId = remote.keyId;
        const fileSeed = this.readInstallationFile() || {};
        this.writeInstallationFile({
          ...fileSeed,
          installationUuid: state.installationUuid,
          apiToken: state.apiToken,
          installKind: state.installKind,
          cachedPublicKey: remote.pem,
          cachedKeyId: remote.keyId,
        });
      }
    }

    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const graceHours = Math.max(1, Number(payload.offlineGraceHours || state.offlineGraceHours || 168));
    const modules = defaultModulesMap('active');
    if (payload.modules && typeof payload.modules === 'object') {
      for (const code of CENTRAL_MODULE_CODES) {
        if (payload.modules[code] === 'suspended' || payload.modules[code] === 'active') {
          modules[code] = payload.modules[code];
        }
      }
    }

    state.registeredCentrally = true;
    state.installationStatus = payload.installationStatus || 'pending';
    state.licenseKey = String(payload.licenseKey || '');
    state.licenseStatus = payload.licenseStatus || 'pending_activation';
    state.planName = String(payload.planName || '');
    state.expiresAt = payload.expiresAt || null;
    state.offlineGraceHours = graceHours;
    state.offlineGraceUntil =
      state.licenseStatus === 'active' && state.installationStatus === 'active'
        ? payload.offlineGraceUntil || new Date(nowMs + graceHours * 3600 * 1000).toISOString()
        : null;
    state.lastSyncAt = nowIso;
    state.lastVerifiedAt = nowIso;
    state.lastSyncError = null;
    state.suspensionReason = payload.reason || payload.suspensionReason || null;
    state.allowedModules = modules;
    state.signedPayloadJson = canonicalJson(payload);
    state.payloadSignature = sigStr;
    if (payload.support && typeof payload.support === 'object') {
      state.support = { ...SUPPORT_DEFAULT, ...payload.support };
    }
    state.updatedAt = nowIso;
    return { ok: true, localKeyId: matchedKeyId, serverKeyId: serverEnvelopeKeyId || matchedKeyId };
  }

  public async sync(
    db: any,
    options: { mode?: 'verify' | 'heartbeat'; domainUrl?: string } = {}
  ): Promise<{ synced: boolean; status: EvaluatedLicenseStatus; dbChanged: boolean }> {
    const cfg = this.getConfig();
    const { state, changed } = this.ensureLocalState(db);
    let dbChanged = changed;

    if (!cfg.centralApiUrl) {
      return {
        synced: true,
        status: this.evaluate(db),
        dbChanged,
      };
    }

    const domainUrl = options.domainUrl || '';
    const fingerprint = this.buildServerFingerprint();
    const nonce = crypto.randomBytes(8).toString('hex');
    const endpoint = !state.registeredCentrally
      ? 'register'
      : options.mode === 'heartbeat'
      ? 'heartbeat'
      : 'verify';

    const bodyPayload: Record<string, any> = {
      installationUuid: state.installationUuid,
      apiToken: state.apiToken,
      agencyName: db.agency?.name || 'GESIMMO Pro',
      domainUrl,
      serverFingerprint: fingerprint,
      appVersion: cfg.appVersion,
      isExistingInstallation: state.installKind === 'legacy',
      email: db.agency?.email || '',
      phone: db.agency?.phone || '',
      nonce,
    };

    const headers: Record<string, string> = {};
    if (state.registeredCentrally && state.apiToken) {
      headers['X-Installation-Id'] = state.installationUuid;
      headers['X-Installation-Token'] = state.apiToken;
    }

    let res = await this.fetchCentralJson(endpoint, 'POST', bodyPayload, headers);
    if (res.status === 404 && endpoint !== 'register') {
      res = await this.fetchCentralJson('register', 'POST', bodyPayload, {});
    }

    const nowIso = new Date().toISOString();
    if ((res.ok || res.status === 403) && res.data?.payload && res.data?.signature) {
      if (res.data.apiToken) {
        state.apiToken = String(res.data.apiToken);
      }
      const applied = await this.verifyAndApplySignedResponse(state, res.data, nonce);
      if (applied.ok) {
        db.agencyLicenseState = state;
        return { synced: true, status: this.evaluate(db), dbChanged: true };
      }
      console.error(
        `GESIMMO LICENSE CRYPTO FAILURE uuid=${state.installationUuid} endpoint=${endpoint} http=${res.status} step=${applied.step || 'unknown'} localKeyId=${applied.localKeyId || ''} serverKeyId=${applied.serverKeyId || ''}`
      );
      state.lastSyncAt = nowIso;
      state.lastSyncError = `AUTH_ERROR: ${applied.reason || 'Erreur de vérification cryptographique.'}`;
      state.updatedAt = nowIso;
      db.agencyLicenseState = state;
      return { synced: false, status: this.evaluate(db), dbChanged: true };
    }

    state.lastSyncAt = nowIso;
    if (res.status === 400 || res.status === 401 || res.status === 403) {
      state.lastSyncError = `AUTH_ERROR: ${res.error || 'Réponse non authentifiée ou refusée par le serveur central'}`;
    } else {
      state.lastSyncError = res.error || 'Serveur central injoignable';
    }
    state.updatedAt = nowIso;
    db.agencyLicenseState = state;
    return { synced: false, status: this.evaluate(db), dbChanged: true };
  }

  public async getStatus(
    db: any,
    options: { forceSync?: boolean; mode?: 'verify' | 'heartbeat'; domainUrl?: string } = {}
  ): Promise<{ status: EvaluatedLicenseStatus; dbChanged: boolean }> {
    const cfg = this.getConfig();
    const { state, changed } = this.ensureLocalState(db);
    let dbChanged = changed;

    if (!cfg.centralApiUrl) {
      return { status: this.evaluate(db), dbChanged };
    }

    const lastSyncMs = state.lastSyncAt ? new Date(state.lastSyncAt).getTime() : 0;
    const dueForSync = !state.registeredCentrally || !lastSyncMs || Date.now() - lastSyncMs >= cfg.syncIntervalSeconds * 1000;
    if (options.forceSync || dueForSync) {
      const res = await this.sync(db, { mode: options.mode || 'verify', domainUrl: options.domainUrl });
      return { status: res.status, dbChanged: dbChanged || res.dbChanged };
    }

    return { status: this.evaluate(db), dbChanged };
  }

  public async transfer(
    db: any,
    transferToken: string,
    domainUrl: string
  ): Promise<{ ok: boolean; message: string; status: EvaluatedLicenseStatus; dbChanged: boolean }> {
    const cfg = this.getConfig();
    const { state } = this.ensureLocalState(db);
    if (!cfg.centralApiUrl) {
      return {
        ok: false,
        message: 'Serveur central non configuré dans cet environnement Node.',
        status: this.evaluate(db),
        dbChanged: false,
      };
    }

    const nonce = crypto.randomBytes(8).toString('hex');
    const res = await this.fetchCentralJson('transfer', 'POST', {
      transferToken: transferToken.trim(),
      installationUuid: state.installationUuid,
      apiToken: state.apiToken,
      domainUrl,
      serverFingerprint: this.buildServerFingerprint(),
      agencyName: db.agency?.name || 'GESIMMO Pro',
      appVersion: cfg.appVersion,
      nonce,
    });

    if (!res.ok) {
      return {
        ok: false,
        message: res.error || res.data?.message || 'Échec du transfert de licence.',
        status: this.evaluate(db),
        dbChanged: false,
      };
    }

    if (res.data?.apiToken) {
      state.apiToken = String(res.data.apiToken);
    }
    const applied = await this.verifyAndApplySignedResponse(state, res.data, nonce);
    if (!applied.ok) {
      return {
        ok: false,
        message: applied.reason || 'Signature centrale invalide après transfert.',
        status: this.evaluate(db),
        dbChanged: true,
      };
    }

    db.agencyLicenseState = state;
    return {
      ok: true,
      message: res.data?.message || 'Installation transférée et réactivée avec succès.',
      status: this.evaluate(db),
      dbChanged: true,
    };
  }

  public evaluate(db: any): EvaluatedLicenseStatus {
    const cfg = this.getConfig();
    const { state } = this.ensureLocalState(db);
    const modules = { ...defaultModulesMap('active'), ...(state.allowedModules || {}) };
    const support = state.support?.company ? state.support : { ...SUPPORT_DEFAULT };
    const localKeyId = this.getActiveLocalKeyId(state) || null;

    if (!cfg.centralApiUrl) {
      const blockedFromOverride =
        state.installationStatus === 'suspended' ||
        state.installationStatus === 'revoked' ||
        state.licenseStatus === 'suspended' ||
        state.licenseStatus === 'expired';
      return {
        installationUuid: state.installationUuid,
        installKind: state.installKind,
        registeredCentrally: state.registeredCentrally,
        installationStatus: blockedFromOverride ? state.installationStatus : 'active',
        licenseKey: state.licenseKey,
        licenseStatus: blockedFromOverride ? state.licenseStatus : 'active',
        planName: state.planName || 'Aperçu local',
        expiresAt: state.expiresAt,
        transitionEndsAt: state.transitionEndsAt,
        offlineGraceHours: state.offlineGraceHours,
        offlineGraceUntil: state.offlineGraceUntil,
        lastSyncAt: state.lastSyncAt,
        lastVerifiedAt: state.lastVerifiedAt,
        lastSyncError: state.lastSyncError,
        localKeyId,
        mode: 'preview_local',
        blocked: blockedFromOverride,
        blockCode: blockedFromOverride
          ? state.licenseStatus === 'expired'
            ? 'LICENSE_EXPIRED'
            : 'LICENSE_SUSPENDED'
          : null,
        message: blockedFromOverride
          ? state.suspensionReason || 'Licence suspendue.'
          : 'Mode aperçu local Node actif (configurez GESIMMO_CENTRAL_API_URL pour la synchronisation centrale).',
        modules,
        support,
        appVersion: cfg.appVersion,
      };
    }

    const nowMs = Date.now();
    const transitionEndsMs = state.transitionEndsAt ? new Date(state.transitionEndsAt).getTime() : 0;
    const inLegacyTransition = state.installKind === 'legacy' && transitionEndsMs > nowMs && !state.registeredCentrally;
    const expiresMs = state.expiresAt ? new Date(state.expiresAt).getTime() : 0;
    const graceUntilMs = state.offlineGraceUntil ? new Date(state.offlineGraceUntil).getTime() : 0;
    const lastVerifiedMs = state.lastVerifiedAt ? new Date(state.lastVerifiedAt).getTime() : 0;
    const rawSyncError = state.lastSyncError || '';
    const isAuthError = rawSyncError.startsWith('AUTH_ERROR:');
    const syncError = isAuthError ? rawSyncError.slice('AUTH_ERROR:'.length).trim() : rawSyncError;

    let blocked = false;
    let blockCode: string | null = null;
    let mode: EvaluatedLicenseStatus['mode'] = 'online';
    let message = 'Licence active et vérifiée.';

    if (isAuthError) {
      blocked = true;
      blockCode = 'LICENSE_INVALID_RESPONSE';
      message = syncError || 'Réponse centrale invalide ou installation non authentifiée.';
    } else if (inLegacyTransition) {
      mode = 'legacy_transition';
      const daysLeft = Math.max(1, Math.ceil((transitionEndsMs - nowMs) / 86400000));
      message = `Période de transition installation existante active (${daysLeft} jour(s) restant(s)).`;
    } else if (state.installationStatus === 'suspended' || state.installationStatus === 'revoked') {
      blocked = true;
      blockCode = 'INSTALLATION_SUSPENDED';
      message = state.suspensionReason || 'Cette installation GESIMMO Pro a été suspendue par Alliance Informatique.';
    } else if (state.licenseStatus === 'suspended') {
      blocked = true;
      blockCode = 'LICENSE_SUSPENDED';
      message = state.suspensionReason || 'La licence de cette installation est actuellement suspendue.';
    } else if (state.licenseStatus === 'expired' || (expiresMs > 0 && expiresMs <= nowMs && state.licenseStatus === 'active')) {
      blocked = true;
      blockCode = 'LICENSE_EXPIRED';
      message = 'La licence GESIMMO Pro est arrivée à expiration.';
    } else if (state.licenseStatus === 'pending_activation' || state.installationStatus === 'pending') {
      blocked = true;
      blockCode = 'LICENSE_PENDING_ACTIVATION';
      message = state.registeredCentrally
        ? "Installation enregistrée auprès d'Alliance Informatique, en attente d'activation de licence."
        : "Nouvelle installation en attente d'enregistrement et d'activation par Alliance Informatique.";
    } else if (state.licenseStatus === 'active' && state.installationStatus === 'active' && syncError) {
      if (lastVerifiedMs > 0 && graceUntilMs >= nowMs) {
        mode = 'offline_grace';
        const hoursLeft = Math.max(1, Math.ceil((graceUntilMs - nowMs) / 3600000));
        message = `Mode hors-ligne toléré (${hoursLeft} h restante(s) sur les 7 jours de grâce).`;
      } else if (state.installKind === 'legacy' && transitionEndsMs > nowMs) {
        mode = 'legacy_transition';
        message = 'Serveur central temporairement injoignable (transition 30j en cours).';
      } else {
        blocked = true;
        blockCode = 'OFFLINE_GRACE_EXPIRED';
        message = 'La durée maximale de tolérance hors-ligne (7 jours) est dépassée. Une vérification en ligne est requise.';
      }
    }

    return {
      installationUuid: state.installationUuid,
      installKind: state.installKind,
      registeredCentrally: state.registeredCentrally,
      installationStatus: state.installationStatus,
      licenseKey: state.licenseKey,
      licenseStatus: state.licenseStatus,
      planName: state.planName,
      expiresAt: state.expiresAt,
      transitionEndsAt: state.transitionEndsAt,
      offlineGraceHours: state.offlineGraceHours,
      offlineGraceUntil: state.offlineGraceUntil,
      lastSyncAt: state.lastSyncAt,
      lastVerifiedAt: state.lastVerifiedAt,
      lastSyncError: syncError || null,
      localKeyId,
      mode,
      blocked,
      blockCode,
      message,
      modules,
      support,
      appVersion: cfg.appVersion,
    };
  }

  public isModuleActive(db: any, moduleCode: string, evaluated?: EvaluatedLicenseStatus): boolean {
    const status = evaluated || this.evaluate(db);
    if (status.blocked) return false;
    return (status.modules?.[moduleCode] ?? 'active') === 'active';
  }
}
