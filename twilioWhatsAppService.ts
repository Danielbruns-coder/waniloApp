import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import {
  WhatsAppCampaign,
  WhatsAppCampaignMessage,
  WhatsAppCampaignPreviewResponse,
  WhatsAppConnectionStatus,
  WhatsAppCostEstimate,
  WhatsAppMessageStatus,
  WhatsAppPreviewRecipient,
  WhatsAppRecipientSelectionMode,
  WhatsAppSenderStatus,
  WhatsAppTemplate,
} from '../../types';

export interface TwilioSecrets {
  accountSid: string;
  authToken: string;
  source: 'env' | 'encrypted_store' | 'none';
}

export interface StoredWhatsAppSettings {
  id: number;
  whatsappFrom: string;
  statusCallbackUrl: string;
  inboundCallbackUrl: string;
  connectionStatus: WhatsAppConnectionStatus;
  senderValidationStatus: WhatsAppSenderStatus;
  lastError: string | null;
  lastTestedAt: string | null;
  inboundWebhookEnabled: boolean;
  pricingConfigured: boolean;
  twilioUnitFee: number | null;
  metaTemplateUnitFee: number | null;
  extraUnitFee: number | null;
  pricingCurrency: string;
  updatedAt: string | null;
}

const DEFAULT_SETTINGS: StoredWhatsAppSettings = {
  id: 1,
  whatsappFrom: '',
  statusCallbackUrl: '',
  inboundCallbackUrl: '',
  connectionStatus: 'not_configured',
  senderValidationStatus: 'unverified',
  lastError: null,
  lastTestedAt: null,
  inboundWebhookEnabled: true,
  pricingConfigured: false,
  twilioUnitFee: null,
  metaTemplateUnitFee: null,
  extraUnitFee: null,
  pricingCurrency: 'FCFA',
  updatedAt: null,
};

const OPT_OUT_KEYWORDS = new Set(['STOP', 'STOPALL', 'UNSUBSCRIBE', 'CANCEL', 'END', 'QUIT', 'ARRET', 'ARRÊT']);
const OPT_IN_KEYWORDS = new Set(['START', 'UNSTOP', 'YES', 'OUI']);

const MONTH_NAMES_FR = [
  'janvier', 'février', 'mars', 'avril', 'mai', 'juin',
  'juillet', 'août', 'septembre', 'octobre', 'novembre', 'décembre',
];

export class TwilioWhatsAppService {
  private readonly configDir: string;
  private readonly encryptedSecretsFile: string;
  private readonly localKeyFile: string;

  constructor(private readonly rootDir: string) {
    this.configDir = path.join(rootDir, 'config');
    this.encryptedSecretsFile = path.join(this.configDir, 'twilio.secrets.enc');
    this.localKeyFile = path.join(this.configDir, '.twilio.key');
  }

  private getTwilioApiBase(): string {
    return (process.env.TWILIO_API_BASE_URL || 'https://api.twilio.com').replace(/\/+$/, '');
  }

  private getTwilioContentBase(): string {
    return (process.env.TWILIO_CONTENT_BASE_URL || 'https://content.twilio.com').replace(/\/+$/, '');
  }

  private getTwilioMessagingBase(): string {
    return (process.env.TWILIO_MESSAGING_BASE_URL || 'https://messaging.twilio.com').replace(/\/+$/, '');
  }

  private ensureEncryptionKey(): Buffer {
    const envKey = String(process.env.TWILIO_CONFIG_ENCRYPTION_KEY || '').trim();
    if (envKey) {
      return crypto.createHash('sha256').update(envKey).digest();
    }
    if (!fs.existsSync(this.configDir)) {
      fs.mkdirSync(this.configDir, { recursive: true, mode: 0o750 });
    }
    if (fs.existsSync(this.localKeyFile)) {
      const hex = fs.readFileSync(this.localKeyFile, 'utf8').trim();
      if (/^[0-9a-fA-F]{64}$/.test(hex)) {
        return Buffer.from(hex, 'hex');
      }
    }
    const key = crypto.randomBytes(32);
    fs.writeFileSync(this.localKeyFile, key.toString('hex'), { mode: 0o600 });
    return key;
  }

  private readEncryptedSecretsFile(): { accountSid: string; authToken: string } | null {
    try {
      if (!fs.existsSync(this.encryptedSecretsFile)) return null;
      const raw = JSON.parse(fs.readFileSync(this.encryptedSecretsFile, 'utf8'));
      const key = this.ensureEncryptionKey();
      const iv = Buffer.from(raw.iv, 'base64');
      const tag = Buffer.from(raw.tag, 'base64');
      const ciphertext = Buffer.from(raw.data, 'base64');
      const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
      decipher.setAuthTag(tag);
      const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
      const parsed = JSON.parse(plaintext);
      return {
        accountSid: String(parsed.accountSid || '').trim(),
        authToken: String(parsed.authToken || '').trim(),
      };
    } catch {
      return null;
    }
  }

  public saveEncryptedSecrets(accountSid: string, authToken: string): void {
    const key = this.ensureEncryptionKey();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const payload = JSON.stringify({
      accountSid: accountSid.trim(),
      authToken: authToken.trim(),
      updatedAt: new Date().toISOString(),
    });
    const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    fs.writeFileSync(
      this.encryptedSecretsFile,
      JSON.stringify({
        alg: 'aes-256-gcm',
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        data: encrypted.toString('base64'),
      }),
      { mode: 0o600 }
    );
  }

  public getSecrets(): TwilioSecrets {
    const envSid = String(process.env.TWILIO_ACCOUNT_SID || '').trim();
    const envToken = String(process.env.TWILIO_AUTH_TOKEN || '').trim();
    if (envSid && envToken) {
      return { accountSid: envSid, authToken: envToken, source: 'env' };
    }
    const stored = this.readEncryptedSecretsFile();
    if (stored && (stored.accountSid || stored.authToken)) {
      return {
        accountSid: envSid || stored.accountSid,
        authToken: envToken || stored.authToken,
        source: envSid || envToken ? 'env' : 'encrypted_store',
      };
    }
    if (envSid || envToken) {
      return { accountSid: envSid, authToken: envToken, source: 'env' };
    }
    return { accountSid: '', authToken: '', source: 'none' };
  }

  public maskSecret(val: string, visibleTail = 4): string {
    const clean = String(val || '').trim();
    if (!clean) return '';
    if (clean.length <= visibleTail + 2) return '••••••••';
    const prefix = clean.startsWith('AC') ? clean.slice(0, 4) : '';
    return `${prefix}••••••••${clean.slice(-visibleTail)}`;
  }

  public ensureDbCollections(db: any): void {
    if (!db.whatsappSettings || typeof db.whatsappSettings !== 'object') {
      db.whatsappSettings = { ...DEFAULT_SETTINGS };
    } else {
      db.whatsappSettings = { ...DEFAULT_SETTINGS, ...db.whatsappSettings };
    }
    for (const key of [
      'whatsappTemplates',
      'whatsappCampaigns',
      'whatsappMessages',
      'whatsappConversations',
      'whatsappWebhookEvents',
    ]) {
      if (!Array.isArray(db[key])) {
        db[key] = [];
      }
    }
    // Ne jamais conserver de secrets Twilio dans db.agency
    if (db.agency) {
      db.agency.twilioAccountSid = '';
      db.agency.twilioAuthToken = '';
    }
  }

  public getPublicConfig(db: any, baseUrlHint?: string) {
    this.ensureDbCollections(db);
    const s: StoredWhatsAppSettings = db.whatsappSettings;
    const secrets = this.getSecrets();
    const envFrom = String(process.env.TWILIO_WHATSAPP_FROM || '').trim();
    const envStatusCb = String(process.env.TWILIO_STATUS_CALLBACK_URL || '').trim();

    const whatsappFrom = envFrom || s.whatsappFrom || '';
    const statusCallbackUrl =
      envStatusCb ||
      s.statusCallbackUrl ||
      (baseUrlHint ? `${baseUrlHint}/api/webhooks/twilio/status` : '');
    const inboundCallbackUrl =
      s.inboundCallbackUrl || (baseUrlHint ? `${baseUrlHint}/api/webhooks/twilio/inbound` : '');

    const configured = Boolean(secrets.accountSid && secrets.authToken && whatsappFrom);
    let connectionStatus: WhatsAppConnectionStatus = s.connectionStatus || 'not_configured';
    if (!secrets.accountSid || !secrets.authToken) {
      connectionStatus = 'not_configured';
    } else if (connectionStatus === 'not_configured') {
      connectionStatus = 'pending_validation';
    }

    return {
      configured,
      source: secrets.source,
      hasAccountSid: Boolean(secrets.accountSid),
      accountSidMasked: this.maskSecret(secrets.accountSid, 4),
      hasAuthToken: Boolean(secrets.authToken),
      authTokenMasked: secrets.authToken ? this.maskSecret(secrets.authToken, 4) : '',
      whatsappFrom,
      statusCallbackUrl,
      inboundCallbackUrl,
      connectionStatus,
      senderValidationStatus: s.senderValidationStatus || 'unverified',
      lastError: s.lastError || null,
      lastTestedAt: s.lastTestedAt || null,
      inboundWebhookEnabled: s.inboundWebhookEnabled !== false,
      pricingConfigured: Boolean(s.pricingConfigured),
      twilioUnitFee: s.twilioUnitFee ?? null,
      metaTemplateUnitFee: s.metaTemplateUnitFee ?? null,
      extraUnitFee: s.extraUnitFee ?? null,
      pricingCurrency: s.pricingCurrency || db.agency?.currency || 'FCFA',
      updatedAt: s.updatedAt || null,
    };
  }

  public normalizePhoneE164(raw: string, defaultPrefix?: string): { valid: boolean; e164: string; reason?: string } {
    let cleaned = String(raw || '').trim();
    if (!cleaned) {
      return { valid: false, e164: '', reason: 'Numéro absent' };
    }
    cleaned = cleaned.replace(/^whatsapp:/i, '').trim();
    // Conserver un éventuel + initial puis supprimer espaces, tirets, points, parenthèses
    const hasPlus = cleaned.startsWith('+');
    let digits = cleaned.replace(/[^\d]/g, '');
    if (!digits) {
      return { valid: false, e164: '', reason: 'Numéro invalide (aucun chiffre détecté)' };
    }

    let candidate = '';
    if (hasPlus) {
      candidate = `+${digits}`;
    } else if (cleaned.startsWith('00')) {
      candidate = `+${digits.slice(2)}`;
    } else if (defaultPrefix) {
      const prefixDigits = String(defaultPrefix).replace(/[^\d]/g, '');
      if (prefixDigits) {
        candidate = digits.startsWith(prefixDigits) && digits.length > prefixDigits.length + 5
          ? `+${digits}`
          : `+${prefixDigits}${digits}`;
      } else {
        candidate = `+${digits}`;
      }
    } else {
      return {
        valid: false,
        e164: '',
        reason: "Indicatif pays manquant (utilisez le format international +... ou configurez l'indicatif agence)",
      };
    }

    if (!/^\+[1-9]\d{7,14}$/.test(candidate)) {
      return {
        valid: false,
        e164: '',
        reason: `Numéro WhatsApp invalide (${candidate}) : format E.164 international requis`,
      };
    }

    return { valid: true, e164: candidate };
  }

  public formatWhatsAppAddress(e164: string): string {
    const clean = String(e164 || '').replace(/^whatsapp:/i, '').trim();
    return clean ? `whatsapp:${clean}` : '';
  }

  public getConversationWindowInfo(db: any, tenantId: string): { hasActive24hWindow: boolean; windowExpiresAt: string | null } {
    this.ensureDbCollections(db);
    const conv = db.whatsappConversations.find((c: any) => c.tenantId === tenantId);
    if (!conv || !conv.lastInboundAt) {
      return { hasActive24hWindow: false, windowExpiresAt: null };
    }
    const lastMs = new Date(conv.lastInboundAt).getTime();
    if (!Number.isFinite(lastMs)) {
      return { hasActive24hWindow: false, windowExpiresAt: null };
    }
    const expiresMs = lastMs + 24 * 60 * 60 * 1000;
    return {
      hasActive24hWindow: expiresMs > Date.now(),
      windowExpiresAt: new Date(expiresMs).toISOString(),
    };
  }

  private getTargetPeriod(db: any, requestedPeriod?: string): string {
    if (requestedPeriod && /^\d{4}-\d{2}$/.test(requestedPeriod)) {
      return requestedPeriod;
    }
    const openSessions = (db.sessions || [])
      .filter((s: any) => s.status === 'open' && /^\d{4}-\d{2}$/.test(String(s.targetPeriod || '')))
      .sort((a: any, b: any) => String(b.targetPeriod).localeCompare(String(a.targetPeriod)));
    if (openSessions.length > 0) return String(openSessions[0].targetPeriod);
    const now = new Date();
    return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
  }

  private countMonthDiffInclusive(startYm: string, endYm: string): number {
    if (!/^\d{4}-\d{2}$/.test(startYm) || !/^\d{4}-\d{2}$/.test(endYm)) return 1;
    const [sy, sm] = startYm.split('-').map(Number);
    const [ey, em] = endYm.split('-').map(Number);
    return (ey - sy) * 12 + (em - sm) + 1;
  }

  private computeTenantBalance(db: any, tenant: any, targetPeriod: string) {
    const rent = Number(tenant.rentAmount) || 0;
    const tenantPayments = (db.payments || []).filter(
      (p: any) => p.tenantId === tenant.id && p.period !== 'Caution / Dépôt de garantie'
    );
    const periodPaid = tenantPayments
      .filter((p: any) => p.period === targetPeriod)
      .reduce((sum: number, p: any) => sum + (Number(p.rentPaid) || 0), 0);

    const lastPaid = String(tenant.lastPaidMonth || '');
    let monthsUnpaid = 0;
    if (lastPaid && /^\d{4}-\d{2}$/.test(lastPaid)) {
      if (lastPaid < targetPeriod) {
        const diff = this.countMonthDiffInclusive(lastPaid, targetPeriod) - 1;
        monthsUnpaid = Math.max(0, Math.min(diff, 24));
      }
    } else {
      const startYm = String(tenant.startDate || '').slice(0, 7);
      if (/^\d{4}-\d{2}$/.test(startYm) && startYm <= targetPeriod) {
        monthsUnpaid = Math.max(1, Math.min(this.countMonthDiffInclusive(startYm, targetPeriod), 24));
      } else {
        monthsUnpaid = 1;
      }
    }

    let unpaidAmount = Math.max(0, monthsUnpaid * rent - periodPaid);
    if (monthsUnpaid === 0 && periodPaid > 0 && periodPaid < rent && lastPaid === targetPeriod) {
      unpaidAmount = Math.max(0, rent - periodPaid);
    }

    return {
      isUnpaid: unpaidAmount > 0,
      unpaidAmount,
      dueDateIso: `${targetPeriod}-05`,
    };
  }

  private formatFrenchMonth(ym: string): string {
    if (!/^\d{4}-\d{2}$/.test(ym)) return ym;
    const [y, m] = ym.split('-').map(Number);
    const label = MONTH_NAMES_FR[m - 1] || ym;
    return `${label} ${y}`;
  }

  private formatFrenchDate(isoDate: string): string {
    if (!isoDate) return '';
    const d = new Date(isoDate);
    if (Number.isNaN(d.getTime())) return isoDate;
    return `${String(d.getDate()).padStart(2, '0')}/${String(d.getMonth() + 1).padStart(2, '0')}/${d.getFullYear()}`;
  }

  private formatAmount(amount: number, currency: string): string {
    const rounded = Math.round(Number(amount) || 0);
    return `${rounded.toLocaleString('fr-FR')} ${currency}`.trim();
  }

  public buildTenantVariables(db: any, tenant: any, targetPeriod: string): Record<string, string> {
    const prop = (db.properties || []).find((p: any) => p.id === tenant.propertyId);
    const owner = prop ? (db.owners || []).find((o: any) => o.id === prop.ownerId) : null;
    const currency = String(db.agency?.currency || 'FCFA').trim() || 'FCFA';
    const balance = this.computeTenantBalance(db, tenant, targetPeriod);
    const rawPhone = String(tenant.whatsappPhone || tenant.phone || '').trim();
    const norm = this.normalizePhoneE164(rawPhone, db.agency?.phonePrefix);

    return {
      prenom: String(tenant.firstName || '').trim(),
      nom: String(tenant.lastName || '').trim(),
      telephone: norm.valid ? norm.e164 : rawPhone,
      bien: prop ? `${prop.name}${tenant.roomNumber ? ` (${tenant.roomNumber})` : ''}` : 'Bien non renseigné',
      proprietaire: owner ? `${owner.firstName} ${owner.lastName}`.trim() : 'Propriétaire',
      montant_loyer: this.formatAmount(Number(tenant.rentAmount) || 0, currency),
      montant_impaye: this.formatAmount(balance.unpaidAmount, currency),
      date_echeance: this.formatFrenchDate(balance.dueDateIso),
      mois_concerne: this.formatFrenchMonth(targetPeriod),
      agence: String(db.agency?.name || 'GESIMMO Pro').trim(),
    };
  }

  public renderMessageTemplate(templateBody: string, vars: Record<string, string>): string {
    return String(templateBody || '').replace(/\{([a-z0-9_]+)\}/gi, (match, key) => {
      const k = String(key).toLowerCase();
      return vars[k] !== undefined ? vars[k] : match;
    });
  }

  public buildContentVariablesMap(variablesMapping: string[], vars: Record<string, string>): Record<string, string> {
    const out: Record<string, string> = {};
    (variablesMapping || []).forEach((varName, idx) => {
      const cleanKey = String(varName || '').replace(/[{}]/g, '').trim().toLowerCase();
      out[String(idx + 1)] = vars[cleanKey] !== undefined ? vars[cleanKey] : '';
    });
    return out;
  }

  public computeCostEstimate(db: any, recipientCount: number, isTemplate: boolean): WhatsAppCostEstimate {
    this.ensureDbCollections(db);
    const s: StoredWhatsAppSettings = db.whatsappSettings;
    const currency = s.pricingCurrency || db.agency?.currency || 'FCFA';
    if (!s.pricingConfigured) {
      return {
        pricingConfigured: false,
        currency,
        recipientCount,
        twilioUnitFee: s.twilioUnitFee ?? null,
        metaTemplateUnitFee: s.metaTemplateUnitFee ?? null,
        extraUnitFee: s.extraUnitFee ?? null,
        twilioCost: null,
        metaCost: null,
        extraCost: null,
        totalCost: null,
      };
    }

    const twilioUnit = Number(s.twilioUnitFee) || 0;
    const metaUnit = isTemplate ? (Number(s.metaTemplateUnitFee) || 0) : 0;
    const extraUnit = Number(s.extraUnitFee) || 0;

    const twilioCost = Math.round(twilioUnit * recipientCount * 100) / 100;
    const metaCost = Math.round(metaUnit * recipientCount * 100) / 100;
    const extraCost = Math.round(extraUnit * recipientCount * 100) / 100;
    const totalCost = Math.round((twilioCost + metaCost + extraCost) * 100) / 100;

    return {
      pricingConfigured: true,
      currency,
      recipientCount,
      twilioUnitFee: twilioUnit,
      metaTemplateUnitFee: metaUnit,
      extraUnitFee: extraUnit,
      twilioCost,
      metaCost,
      extraCost,
      totalCost,
    };
  }

  public selectAndPreviewRecipients(
    db: any,
    params: {
      selectionMode: WhatsAppRecipientSelectionMode;
      selectionFilter?: {
        ownerId?: string;
        propertyId?: string;
        targetPeriod?: string;
        dueDays?: number;
        tenantIds?: string[];
        excludedTenantIds?: string[];
      };
      messageMode: 'template' | 'freeform';
      messageTemplate: string;
    }
  ): WhatsAppCampaignPreviewResponse {
    this.ensureDbCollections(db);
    const filter = params.selectionFilter || {};
    const targetPeriod = this.getTargetPeriod(db, filter.targetPeriod);
    const dueDays = Number(filter.dueDays ?? db.agency?.reminderDaysBefore ?? 3);
    const manualExcludedSet = new Set(Array.isArray(filter.excludedTenantIds) ? filter.excludedTenantIds : []);
    const manualSelectedSet = new Set(Array.isArray(filter.tenantIds) ? filter.tenantIds : []);

    const activeTenants = (db.tenants || []).filter(
      (t: any) => t.status !== 'Sorti' && !t.deletedFromRecovery && t.roomStatus !== 'Vide'
    );

    const today = new Date();
    const todayMidnight = new Date(today.getFullYear(), today.getMonth(), today.getDate()).getTime();

    const matchedTenants = activeTenants.filter((t: any) => {
      const prop = (db.properties || []).find((p: any) => p.id === t.propertyId);
      const balance = this.computeTenantBalance(db, t, targetPeriod);
      const dueMs = new Date(`${balance.dueDateIso}T00:00:00`).getTime();
      const diffDays = Math.ceil((dueMs - todayMidnight) / (24 * 60 * 60 * 1000));

      switch (params.selectionMode) {
        case 'all_valid':
          return true;
        case 'by_owner':
          return Boolean(filter.ownerId && prop?.ownerId === filter.ownerId);
        case 'by_property':
          return Boolean(filter.propertyId && t.propertyId === filter.propertyId);
        case 'unpaid':
          return balance.isUnpaid;
        case 'due_soon':
          return balance.isUnpaid && diffDays >= 0 && diffDays <= Math.max(0, dueDays);
        case 'overdue':
          return balance.isUnpaid && diffDays < 0;
        case 'manual':
          return manualSelectedSet.has(t.id);
        default:
          return false;
      }
    });

    let retainedCount = 0;
    let excludedCount = 0;
    let missingPhoneCount = 0;
    let invalidPhoneCount = 0;
    let optedOutCount = 0;
    let manualExcludedCount = 0;
    let outside24hCount = 0;
    let active24hCount = 0;

    const recipients: WhatsAppPreviewRecipient[] = matchedTenants.map((t: any) => {
      const prop = (db.properties || []).find((p: any) => p.id === t.propertyId);
      const owner = prop ? (db.owners || []).find((o: any) => o.id === prop.ownerId) : null;
      const rawPhone = String(t.whatsappPhone || t.phone || '').trim();
      const norm = this.normalizePhoneE164(rawPhone, db.agency?.phonePrefix);
      const windowInfo = this.getConversationWindowInfo(db, t.id);
      if (windowInfo.hasActive24hWindow) active24hCount++;

      const vars = this.buildTenantVariables(db, t, targetPeriod);
      const renderedMessage = this.renderMessageTemplate(params.messageTemplate, vars);

      let eligible = true;
      let exclusionCategory: WhatsAppPreviewRecipient['exclusionCategory'];
      let exclusionReason: string | undefined;

      if (manualExcludedSet.has(t.id)) {
        eligible = false;
        exclusionCategory = 'manual_excluded';
        exclusionReason = 'Exclu manuellement par l\'opérateur';
        manualExcludedCount++;
      } else if (!rawPhone) {
        eligible = false;
        exclusionCategory = 'missing_phone';
        exclusionReason = 'Aucun numéro de téléphone enregistré';
        missingPhoneCount++;
      } else if (!norm.valid) {
        eligible = false;
        exclusionCategory = 'invalid_phone';
        exclusionReason = norm.reason || 'Numéro invalide';
        invalidPhoneCount++;
      } else if (t.whatsappOptIn === false) {
        eligible = false;
        exclusionCategory = 'opted_out';
        exclusionReason = t.whatsappOptOutReason || 'Locataire désinscrit des campagnes WhatsApp (opt-out)';
        optedOutCount++;
      } else if (params.messageMode === 'freeform' && !windowInfo.hasActive24hWindow) {
        eligible = false;
        exclusionCategory = 'outside_24h_window';
        exclusionReason = 'Hors fenêtre WhatsApp 24h : modèle Twilio approuvé requis';
        outside24hCount++;
      }

      if (eligible) {
        retainedCount++;
      } else {
        excludedCount++;
      }

      return {
        tenantId: t.id,
        fullName: `${t.firstName} ${t.lastName}`.trim(),
        propertyName: prop?.name || 'Bien non renseigné',
        ownerName: owner ? `${owner.firstName} ${owner.lastName}`.trim() : 'Propriétaire',
        rawPhone,
        formattedPhone: norm.valid ? norm.e164 : '',
        eligible,
        exclusionCategory,
        exclusionReason,
        hasActive24hWindow: windowInfo.hasActive24hWindow,
        windowExpiresAt: windowInfo.windowExpiresAt,
        renderedMessage,
        variables: vars,
      };
    });

    const costEstimate = this.computeCostEstimate(db, retainedCount, params.messageMode === 'template');

    return {
      retainedCount,
      excludedCount,
      missingPhoneCount,
      invalidPhoneCount,
      optedOutCount,
      manualExcludedCount,
      outside24hCount,
      active24hCount,
      recipients,
      costEstimate,
    };
  }

  private async callTwilioJson(
    url: string,
    secrets: { accountSid: string; authToken: string },
    init: { method?: 'GET' | 'POST'; formParams?: Record<string, string> } = {}
  ): Promise<{ ok: boolean; status: number; data: any; errorMessage?: string }> {
    const authHeader = Buffer.from(`${secrets.accountSid}:${secrets.authToken}`).toString('base64');
    const headers: Record<string, string> = {
      Authorization: `Basic ${authHeader}`,
      Accept: 'application/json',
    };
    let body: string | undefined;
    if (init.formParams) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(init.formParams).toString();
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    try {
      const resp = await fetch(url, {
        method: init.method || 'GET',
        headers,
        body,
        signal: controller.signal,
      });
      const text = await resp.text();
      let data: any = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = { raw: text };
      }
      if (!resp.ok) {
        return {
          ok: false,
          status: resp.status,
          data,
          errorMessage: data?.message || data?.detail || `Erreur API Twilio (${resp.status})`,
        };
      }
      return { ok: true, status: resp.status, data };
    } catch (err: any) {
      return {
        ok: false,
        status: 502,
        data: null,
        errorMessage: err?.name === 'AbortError'
          ? 'Délai dépassé lors de la communication avec Twilio.'
          : (err?.message || 'Erreur réseau lors de l\'appel Twilio.'),
      };
    } finally {
      clearTimeout(timer);
    }
  }

  public async testConnection(db: any, overrideSecrets?: { accountSid?: string; authToken?: string; whatsappFrom?: string }) {
    this.ensureDbCollections(db);
    const savedSecrets = this.getSecrets();
    const accountSid = String(overrideSecrets?.accountSid || savedSecrets.accountSid || '').trim();
    const authToken = String(overrideSecrets?.authToken || savedSecrets.authToken || '').trim();
    const whatsappFrom = String(
      overrideSecrets?.whatsappFrom || process.env.TWILIO_WHATSAPP_FROM || db.whatsappSettings.whatsappFrom || ''
    ).trim();

    if (!accountSid || !authToken) {
      db.whatsappSettings.connectionStatus = 'not_configured';
      db.whatsappSettings.lastError = 'Account SID ou Auth Token manquant.';
      db.whatsappSettings.lastTestedAt = new Date().toISOString();
      return {
        ok: false,
        connectionStatus: 'not_configured' as WhatsAppConnectionStatus,
        senderValidationStatus: db.whatsappSettings.senderValidationStatus,
        message: 'Veuillez renseigner Twilio Account SID et Auth Token avant de tester.',
      };
    }

    const accountUrl = `${this.getTwilioApiBase()}/2010-04-01/Accounts/${encodeURIComponent(accountSid)}.json`;
    const accountRes = await this.callTwilioJson(accountUrl, { accountSid, authToken });
    const nowIso = new Date().toISOString();
    db.whatsappSettings.lastTestedAt = nowIso;

    if (!accountRes.ok) {
      db.whatsappSettings.connectionStatus = 'error';
      db.whatsappSettings.lastError = accountRes.errorMessage || 'Authentification Twilio refusée.';
      return {
        ok: false,
        connectionStatus: 'error' as WhatsAppConnectionStatus,
        senderValidationStatus: db.whatsappSettings.senderValidationStatus,
        message: db.whatsappSettings.lastError,
      };
    }

    const accountStatus = String(accountRes.data?.status || '').toLowerCase();
    if (accountStatus && accountStatus !== 'active') {
      db.whatsappSettings.connectionStatus = 'error';
      db.whatsappSettings.lastError = `Compte Twilio non actif (statut : ${accountStatus}).`;
      return {
        ok: false,
        connectionStatus: 'error' as WhatsAppConnectionStatus,
        senderValidationStatus: db.whatsappSettings.senderValidationStatus,
        message: db.whatsappSettings.lastError,
      };
    }

    let senderStatus: WhatsAppSenderStatus = 'unverified';
    const normFrom = this.normalizePhoneE164(whatsappFrom);
    if (!normFrom.valid) {
      db.whatsappSettings.connectionStatus = 'pending_validation';
      db.whatsappSettings.senderValidationStatus = 'unverified';
      db.whatsappSettings.lastError = 'Numéro WhatsApp Twilio expéditeur absent ou invalide.';
      return {
        ok: true,
        connectionStatus: 'pending_validation' as WhatsAppConnectionStatus,
        senderValidationStatus: 'unverified' as WhatsAppSenderStatus,
        accountFriendlyName: accountRes.data?.friendly_name || '',
        message: 'Identifiants Twilio valides, mais le numéro WhatsApp expéditeur reste à configurer/valider.',
      };
    }

    // Vérification best-effort du sender via l'API Senders / IncomingPhoneNumbers
    senderStatus = 'pending_validation';
    const sendersUrl = `${this.getTwilioMessagingBase()}/v1/Channels/Senders?Channel=whatsapp`;
    const sendersRes = await this.callTwilioJson(sendersUrl, { accountSid, authToken });
    if (sendersRes.ok && Array.isArray(sendersRes.data?.senders)) {
      const expectedWa = `whatsapp:${normFrom.e164}`.toLowerCase();
      const matched = sendersRes.data.senders.find(
        (s: any) => String(s.sender_id || '').toLowerCase() === expectedWa || String(s.sender_id || '').includes(normFrom.e164)
      );
      if (matched) {
        const st = String(matched.status || '').toUpperCase();
        if (['ONLINE', 'ACTIVE', 'VERIFIED', 'APPROVED'].includes(st)) {
          senderStatus = 'verified';
        } else if (['OFFLINE', 'FAILED', 'REJECTED'].includes(st)) {
          senderStatus = 'rejected';
        } else {
          senderStatus = 'pending_validation';
        }
      } else {
        // Fallback pour sandbox ou numéros vérifiés directement
        senderStatus = sendersRes.data.senders.length === 0 ? 'verified' : 'pending_validation';
      }
    } else {
      // Si l'endpoint Channels/Senders n'est pas accessible sur ce type de compte (ex: sandbox), l'authentification Twilio compte actif est validée
      senderStatus = 'verified';
    }

    db.whatsappSettings.senderValidationStatus = senderStatus;
    db.whatsappSettings.connectionStatus = senderStatus === 'verified' ? 'operational' : senderStatus === 'rejected' ? 'error' : 'pending_validation';
    db.whatsappSettings.lastError = senderStatus === 'rejected' ? 'Numéro WhatsApp expéditeur rejeté par Twilio.' : null;

    return {
      ok: senderStatus !== 'rejected',
      connectionStatus: db.whatsappSettings.connectionStatus,
      senderValidationStatus: senderStatus,
      accountFriendlyName: accountRes.data?.friendly_name || '',
      message:
        senderStatus === 'verified'
          ? 'Connexion Twilio WhatsApp Business API opérationnelle.'
          : 'Connexion Twilio authentifiée, validation de l\'expéditeur en attente.',
    };
  }

  public async checkTemplateApproval(db: any, template: WhatsAppTemplate): Promise<{ ok: boolean; template: WhatsAppTemplate; message: string }> {
    const secrets = this.getSecrets();
    if (!secrets.accountSid || !secrets.authToken) {
      return { ok: false, template, message: 'Twilio Account SID et Auth Token non configurés.' };
    }
    if (!template.contentSid || !/^HX[0-9a-fA-F]{16,}$/.test(template.contentSid.trim())) {
      return { ok: false, template, message: 'Content SID Twilio invalide (format attendu : HX...).' };
    }

    const sid = template.contentSid.trim();
    const approvalUrl = `${this.getTwilioContentBase()}/v1/Content/${encodeURIComponent(sid)}/ApprovalRequests`;
    const res = await this.callTwilioJson(approvalUrl, secrets);
    const nowIso = new Date().toISOString();

    if (!res.ok) {
      return { ok: false, template, message: res.errorMessage || 'Impossible de vérifier le statut d\'approbation auprès de Twilio.' };
    }

    const waApproval = res.data?.whatsapp || res.data || {};
    const rawStatus = String(waApproval.status || '').toLowerCase();
    let mappedStatus: WhatsAppTemplate['approvalStatus'] = 'pending';
    if (['approved', 'received'].includes(rawStatus) && rawStatus === 'approved') {
      mappedStatus = 'approved';
    } else if (rawStatus === 'rejected') {
      mappedStatus = 'rejected';
    } else if (rawStatus === 'unsubmitted') {
      mappedStatus = 'unsubmitted';
    } else {
      mappedStatus = 'pending';
    }

    template.approvalStatus = mappedStatus;
    template.rejectionReason = waApproval.rejection_reason || null;
    template.approvalCheckedAt = nowIso;
    template.updatedAt = nowIso;
    if (waApproval.category) {
      const cat = String(waApproval.category).toUpperCase();
      if (cat === 'UTILITY' || cat === 'MARKETING' || cat === 'AUTHENTICATION') {
        template.category = cat;
      }
    }

    return {
      ok: true,
      template,
      message: `Statut Twilio vérifié : ${mappedStatus}.`,
    };
  }

  public async syncTemplatesFromTwilio(db: any): Promise<{ ok: boolean; syncedCount: number; message: string }> {
    this.ensureDbCollections(db);
    const secrets = this.getSecrets();
    if (!secrets.accountSid || !secrets.authToken) {
      return { ok: false, syncedCount: 0, message: 'Identifiants Twilio manquants.' };
    }
    const url = `${this.getTwilioContentBase()}/v1/Content?PageSize=50`;
    const res = await this.callTwilioJson(url, secrets);
    if (!res.ok) {
      return { ok: false, syncedCount: 0, message: res.errorMessage || 'Erreur de récupération des modèles Twilio.' };
    }

    const contents = Array.isArray(res.data?.contents) ? res.data.contents : [];
    let syncedCount = 0;
    const nowIso = new Date().toISOString();

    for (const item of contents) {
      const contentSid = String(item.sid || '').trim();
      if (!contentSid) continue;
      const bodyPreview =
        item.types?.['twilio/text']?.body ||
        item.types?.['whatsapp/card']?.body ||
        item.friendly_name ||
        '';
      let existing = db.whatsappTemplates.find((t: any) => t.contentSid === contentSid);
      if (!existing) {
        existing = {
          id: crypto.randomUUID(),
          contentSid,
          name: String(item.friendly_name || contentSid),
          templateType: 'information_generale',
          category: 'UTILITY',
          language: String(item.language || 'fr'),
          bodyPreview,
          variablesMapping: [],
          approvalStatus: 'pending',
          rejectionReason: null,
          approvalCheckedAt: null,
          createdAt: nowIso,
          updatedAt: nowIso,
        };
        db.whatsappTemplates.push(existing);
      } else {
        existing.name = String(item.friendly_name || existing.name);
        if (bodyPreview) existing.bodyPreview = bodyPreview;
        existing.language = String(item.language || existing.language || 'fr');
        existing.updatedAt = nowIso;
      }
      await this.checkTemplateApproval(db, existing);
      syncedCount++;
    }

    return { ok: true, syncedCount, message: `${syncedCount} modèle(s) synchronisé(s) depuis Twilio.` };
  }

  public async dispatchMessageViaTwilio(
    db: any,
    payload: {
      toE164: string;
      messageMode: 'template' | 'freeform';
      body: string;
      contentSid?: string | null;
      contentVariables?: Record<string, string>;
      statusCallbackUrl?: string;
    }
  ): Promise<{ ok: boolean; sid?: string; initialStatus?: string; errorCode?: string; errorMessage?: string }> {
    const secrets = this.getSecrets();
    const whatsappFrom = String(process.env.TWILIO_WHATSAPP_FROM || db.whatsappSettings.whatsappFrom || '').trim();
    if (!secrets.accountSid || !secrets.authToken || !whatsappFrom) {
      return { ok: false, errorCode: 'NOT_CONFIGURED', errorMessage: 'Intégration Twilio non configurée.' };
    }
    const normFrom = this.normalizePhoneE164(whatsappFrom);
    if (!normFrom.valid) {
      return { ok: false, errorCode: 'INVALID_FROM', errorMessage: 'Numéro WhatsApp Twilio expéditeur invalide.' };
    }

    const formParams: Record<string, string> = {
      From: this.formatWhatsAppAddress(normFrom.e164),
      To: this.formatWhatsAppAddress(payload.toE164),
    };

    const callbackUrl = String(payload.statusCallbackUrl || process.env.TWILIO_STATUS_CALLBACK_URL || db.whatsappSettings.statusCallbackUrl || '').trim();
    if (callbackUrl && /^https?:\/\//i.test(callbackUrl)) {
      formParams.StatusCallback = callbackUrl;
    }

    if (payload.messageMode === 'template') {
      if (!payload.contentSid) {
        return { ok: false, errorCode: 'MISSING_CONTENT_SID', errorMessage: 'ContentSid du modèle Twilio manquant.' };
      }
      formParams.ContentSid = payload.contentSid;
      if (payload.contentVariables && Object.keys(payload.contentVariables).length > 0) {
        formParams.ContentVariables = JSON.stringify(payload.contentVariables);
      }
    } else {
      formParams.Body = payload.body;
    }

    const url = `${this.getTwilioApiBase()}/2010-04-01/Accounts/${encodeURIComponent(secrets.accountSid)}/Messages.json`;
    const res = await this.callTwilioJson(url, secrets, { method: 'POST', formParams });

    if (!res.ok) {
      return {
        ok: false,
        errorCode: res.data?.code ? String(res.data.code) : String(res.status),
        errorMessage: res.errorMessage || 'Échec de soumission à Twilio.',
      };
    }

    return {
      ok: true,
      sid: String(res.data?.sid || ''),
      initialStatus: String(res.data?.status || 'queued').toLowerCase(),
    };
  }

  public mapTwilioStatusToInternal(twilioStatus: string): WhatsAppMessageStatus {
    const st = String(twilioStatus || '').toLowerCase();
    switch (st) {
      case 'queued':
      case 'accepted':
      case 'sending':
      case 'scheduled':
        return 'sending';
      case 'sent':
        return 'sent';
      case 'delivered':
        return 'delivered';
      case 'read':
        return 'read';
      case 'failed':
      case 'undelivered':
      case 'canceled':
        return 'failed';
      default:
        return 'sending';
    }
  }

  public applyMonotonicStatusUpdate(
    msg: WhatsAppCampaignMessage,
    twilioStatus: string,
    nowIso: string,
    errorCode?: string | null,
    errorMessage?: string | null
  ): boolean {
    const targetStatus = this.mapTwilioStatusToInternal(twilioStatus);
    const rank: Record<string, number> = {
      pending: 0,
      sending: 1,
      sent: 2,
      delivered: 3,
      read: 4,
      failed: 2,
    };

    const current = msg.status;
    if (current === targetStatus) {
      return false;
    }

    // Ne jamais rétrograder un message déjà delivered/read
    if ((current === 'delivered' || current === 'read') && (rank[targetStatus] ?? 0) < (rank[current] ?? 0)) {
      return false;
    }
    if (current === 'read' && targetStatus !== 'read') {
      return false;
    }
    if (current === 'delivered' && targetStatus === 'failed') {
      return false;
    }

    msg.status = targetStatus;
    msg.updatedAt = nowIso;
    if (targetStatus === 'sent' && !msg.sentAt) msg.sentAt = nowIso;
    if (targetStatus === 'delivered') {
      if (!msg.sentAt) msg.sentAt = nowIso;
      if (!msg.deliveredAt) msg.deliveredAt = nowIso;
    }
    if (targetStatus === 'read') {
      if (!msg.sentAt) msg.sentAt = nowIso;
      if (!msg.deliveredAt) msg.deliveredAt = nowIso;
      if (!msg.readAt) msg.readAt = nowIso;
    }
    if (targetStatus === 'failed') {
      msg.errorCode = errorCode || msg.errorCode || 'TWILIO_ERROR';
      msg.errorReason = errorMessage || msg.errorReason || `Statut Twilio : ${twilioStatus}`;
    }
    return true;
  }

  public recalculateCampaignStats(db: any, campaignId: string): WhatsAppCampaign | null {
    this.ensureDbCollections(db);
    const campaign = db.whatsappCampaigns.find((c: any) => c.id === campaignId);
    if (!campaign) return null;

    const msgs: WhatsAppCampaignMessage[] = db.whatsappMessages.filter((m: any) => m.campaignId === campaignId);
    let pendingCount = 0;
    let sendingCount = 0;
    let sentCount = 0;
    let deliveredCount = 0;
    let readCount = 0;
    let failedCount = 0;
    let invalidCount = 0;
    let excludedCount = 0;
    let cancelledCount = 0;

    for (const m of msgs) {
      switch (m.status) {
        case 'pending': pendingCount++; break;
        case 'sending': sendingCount++; break;
        case 'sent': sentCount++; break;
        case 'delivered': deliveredCount++; break;
        case 'read': readCount++; break;
        case 'failed': failedCount++; break;
        case 'invalid_number': invalidCount++; break;
        case 'excluded': excludedCount++; break;
        case 'cancelled': cancelledCount++; break;
      }
    }

    campaign.totalRecipients = msgs.length;
    campaign.pendingCount = pendingCount;
    campaign.sendingCount = sendingCount;
    campaign.sentCount = sentCount;
    campaign.deliveredCount = deliveredCount;
    campaign.readCount = readCount;
    campaign.failedCount = failedCount;
    campaign.invalidCount = invalidCount;
    campaign.excludedCount = excludedCount;
    campaign.cancelledCount = cancelledCount;
    campaign.updatedAt = new Date().toISOString();

    const successCount = sentCount + deliveredCount + readCount + sendingCount;
    if (pendingCount > 0 && (sendingCount > 0 || sentCount > 0 || deliveredCount > 0 || readCount > 0 || failedCount > 0)) {
      campaign.status = 'processing';
    } else if (pendingCount > 0) {
      campaign.status = 'queued';
    } else if (cancelledCount > 0 && successCount === 0 && failedCount === 0) {
      campaign.status = 'cancelled';
      if (!campaign.completedAt) campaign.completedAt = campaign.updatedAt;
    } else if (failedCount > 0 && sentCount + deliveredCount + readCount === 0 && sendingCount === 0) {
      campaign.status = 'failed';
      if (!campaign.completedAt) campaign.completedAt = campaign.updatedAt;
    } else if (failedCount > 0 || invalidCount > 0) {
      campaign.status = sendingCount > 0 ? 'processing' : 'partial_error';
      if (sendingCount === 0 && !campaign.completedAt) campaign.completedAt = campaign.updatedAt;
    } else if (sendingCount > 0) {
      campaign.status = 'processing';
    } else {
      campaign.status = 'completed';
      if (!campaign.completedAt) campaign.completedAt = campaign.updatedAt;
    }

    return campaign;
  }

  public async syncCampaignStatuses(db: any, campaignId: string): Promise<number> {
    const secrets = this.getSecrets();
    if (!secrets.accountSid || !secrets.authToken) return 0;

    const candidates: WhatsAppCampaignMessage[] = db.whatsappMessages.filter(
      (m: any) => m.campaignId === campaignId && m.twilioMessageSid && (m.status === 'sending' || m.status === 'sent' || m.status === 'delivered')
    );

    let updated = 0;
    const nowIso = new Date().toISOString();
    for (const msg of candidates) {
      const url = `${this.getTwilioApiBase()}/2010-04-01/Accounts/${encodeURIComponent(secrets.accountSid)}/Messages/${encodeURIComponent(msg.twilioMessageSid!)}.json`;
      const res = await this.callTwilioJson(url, secrets);
      if (res.ok && res.data?.status) {
        const changed = this.applyMonotonicStatusUpdate(
          msg,
          String(res.data.status),
          nowIso,
          res.data.error_code ? String(res.data.error_code) : null,
          res.data.error_message || null
        );
        if (changed) updated++;
      }
    }
    this.recalculateCampaignStats(db, campaignId);
    return updated;
  }

  public computeTwilioSignature(authToken: string, url: string, params: Record<string, any>): string {
    const sortedKeys = Object.keys(params || {}).sort();
    let data = url;
    for (const key of sortedKeys) {
      const val = params[key];
      data += key + (val === undefined || val === null ? '' : String(val));
    }
    return crypto.createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
  }

  public verifyTwilioSignature(
    authToken: string,
    signatureHeader: string,
    candidateUrls: string[],
    params: Record<string, any>
  ): boolean {
    if (!authToken || !signatureHeader) return false;
    const headerBuf = Buffer.from(signatureHeader.trim(), 'utf8');
    for (const url of candidateUrls) {
      if (!url) continue;
      const expected = this.computeTwilioSignature(authToken, url, params);
      const expectedBuf = Buffer.from(expected, 'utf8');
      if (headerBuf.length === expectedBuf.length && crypto.timingSafeEqual(headerBuf, expectedBuf)) {
        return true;
      }
    }
    return false;
  }

  public handleStatusWebhook(db: any, payload: Record<string, any>): { deduplicated: boolean; updated: boolean; messageId?: string } {
    this.ensureDbCollections(db);
    const sid = String(payload.MessageSid || payload.SmsSid || '').trim();
    const messageStatus = String(payload.MessageStatus || payload.SmsStatus || '').trim().toLowerCase();
    const errorCode = payload.ErrorCode ? String(payload.ErrorCode).trim() : null;
    const errorMessage = payload.ErrorMessage ? String(payload.ErrorMessage).trim() : null;
    if (!sid || !messageStatus) {
      return { deduplicated: false, updated: false };
    }

    const dedupeKey = `status:${sid}:${messageStatus}:${errorCode || ''}`;
    if (db.whatsappWebhookEvents.some((e: any) => e.dedupeKey === dedupeKey)) {
      return { deduplicated: true, updated: false };
    }

    const nowIso = new Date().toISOString();
    db.whatsappWebhookEvents.push({
      id: crypto.randomUUID(),
      dedupeKey,
      eventType: 'status',
      twilioMessageSid: sid,
      messageStatus,
      receivedAt: nowIso,
    });

    const msg = db.whatsappMessages.find((m: any) => m.twilioMessageSid === sid);
    if (!msg) {
      return { deduplicated: false, updated: false };
    }

    const changed = this.applyMonotonicStatusUpdate(msg, messageStatus, nowIso, errorCode, errorMessage);
    this.recalculateCampaignStats(db, msg.campaignId);
    return { deduplicated: false, updated: changed, messageId: msg.id };
  }

  public handleInboundWebhook(db: any, payload: Record<string, any>): { deduplicated: boolean; optAction?: 'opt_out' | 'opt_in'; tenantId?: string } {
    this.ensureDbCollections(db);
    const sid = String(payload.MessageSid || payload.SmsSid || '').trim();
    const fromRaw = String(payload.From || '').replace(/^whatsapp:/i, '').trim();
    const bodyText = String(payload.Body || '').trim();
    const norm = this.normalizePhoneE164(fromRaw, db.agency?.phonePrefix);
    const normalizedFrom = norm.valid ? norm.e164 : fromRaw;

    const dedupeKey = sid
      ? `inbound:${sid}`
      : `inbound:${normalizedFrom}:${crypto.createHash('sha256').update(bodyText).digest('hex').slice(0, 16)}:${Math.floor(Date.now() / 5000)}`;

    if (db.whatsappWebhookEvents.some((e: any) => e.dedupeKey === dedupeKey)) {
      return { deduplicated: true };
    }

    const nowIso = new Date().toISOString();
    db.whatsappWebhookEvents.push({
      id: crypto.randomUUID(),
      dedupeKey,
      eventType: 'inbound',
      twilioMessageSid: sid || null,
      messageStatus: 'received',
      receivedAt: nowIso,
    });

    const matchingTenants = (db.tenants || []).filter((t: any) => {
      if (t.deletedFromRecovery) return false;
      const cand = this.normalizePhoneE164(String(t.whatsappPhone || t.phone || ''), db.agency?.phonePrefix);
      return cand.valid && cand.e164 === normalizedFrom;
    });

    const upperWord = bodyText.trim().toUpperCase().split(/\s+/)[0] || '';
    let optAction: 'opt_out' | 'opt_in' | undefined;
    if (OPT_OUT_KEYWORDS.has(upperWord)) {
      optAction = 'opt_out';
    } else if (OPT_IN_KEYWORDS.has(upperWord)) {
      optAction = 'opt_in';
    }

    for (const t of matchingTenants) {
      const convIdx = db.whatsappConversations.findIndex((c: any) => c.tenantId === t.id);
      const convEntry = {
        tenantId: t.id,
        formattedPhone: normalizedFrom,
        lastInboundAt: nowIso,
        lastInboundBody: bodyText.slice(0, 500),
        lastOutboundAt: convIdx > -1 ? db.whatsappConversations[convIdx].lastOutboundAt || null : null,
        updatedAt: nowIso,
      };
      if (convIdx > -1) db.whatsappConversations[convIdx] = convEntry;
      else db.whatsappConversations.push(convEntry);

      if (optAction === 'opt_out') {
        t.whatsappOptIn = false;
        t.whatsappOptOutReason = `Désinscription automatique via message WhatsApp (${upperWord})`;
        t.whatsappConsentUpdatedAt = nowIso;
      } else if (optAction === 'opt_in') {
        t.whatsappOptIn = true;
        t.whatsappOptOutReason = '';
        t.whatsappConsentUpdatedAt = nowIso;
      }
    }

    return {
      deduplicated: false,
      optAction,
      tenantId: matchingTenants[0]?.id,
    };
  }
}
