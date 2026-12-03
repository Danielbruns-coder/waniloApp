-- STRUCTURE DE LA BASE DE DONNÉES GESIMMO PRO (Mono-Agence Indépendante)

CREATE TABLE IF NOT EXISTS agency (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(191),
    logo LONGTEXT,
    address VARCHAR(191),
    country VARCHAR(100) DEFAULT '',
    city VARCHAR(100) DEFAULT '',
    currency VARCHAR(20) DEFAULT 'FCFA',
    phonePrefix VARCHAR(20) DEFAULT '',
    phone VARCHAR(50),
    email VARCHAR(100),
    website VARCHAR(100),
    tradeRegister VARCHAR(80) DEFAULT NULL,
    ifu VARCHAR(80) DEFAULT NULL,
    reminderEnabled BOOLEAN DEFAULT 0,
    reminderDaysBefore INT DEFAULT 3,
    reminderCount INT DEFAULT 1,
    twilioAccountSid VARCHAR(32) DEFAULT '',
    twilioAuthToken VARCHAR(32) DEFAULT '',
    twilioPhoneNumber VARCHAR(50) DEFAULT '',
    depositMandatory BOOLEAN DEFAULT 0,
    pitFeeLabel VARCHAR(80) DEFAULT 'Fosse / Ordures',
    commissionRate DECIMAL(5,2) DEFAULT 10.00,
    showReversementsHistory BOOLEAN DEFAULT 1,
    showExpensesTotalInRecovery BOOLEAN DEFAULT 1,
    showCommissionsTotalInRecovery BOOLEAN DEFAULT 1,
    showTenantPayments BOOLEAN DEFAULT 1,
    showAgencyAdvances BOOLEAN DEFAULT 1,
    showExpectedRentTotal BOOLEAN DEFAULT 1,
    showCollectedRentTotal BOOLEAN DEFAULT 1,
    showDirectTenantCollections BOOLEAN DEFAULT 1,
    showChargesTotal BOOLEAN DEFAULT 1,
    showDepositsTotal BOOLEAN DEFAULT 1,
    showRentPaidByDeposit BOOLEAN DEFAULT 1,
    showCautionDeductions BOOLEAN DEFAULT 1,
    showEmptyRoomsInRecovery BOOLEAN DEFAULT 0,
    showDeletedTenantsInRecovery BOOLEAN DEFAULT 0,
    showRoomCountsInRecovery BOOLEAN DEFAULT 1,
    ownerFolderFeeMandatory BOOLEAN DEFAULT 1,
    electricityMeterEnabled BOOLEAN DEFAULT 0,
    waterMeterEnabled BOOLEAN DEFAULT 0,
    recoveryColumns TEXT DEFAULT NULL,
    signatureImage LONGTEXT DEFAULT NULL,
    stampImage LONGTEXT DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(50) PRIMARY KEY,
    username VARCHAR(50) UNIQUE,
    email VARCHAR(150) DEFAULT '',
    passwordHash VARCHAR(255),
    fullName VARCHAR(100),
    role VARCHAR(20) NOT NULL DEFAULT 'agent',
    allowedViews TEXT,
    canAccessClosedSessions BOOLEAN DEFAULT 0,
    mustChangePassword BOOLEAN DEFAULT 0,
    isActive BOOLEAN DEFAULT 1,
    lastLoginAt DATETIME DEFAULT NULL,
    updatedAt DATETIME DEFAULT NULL,
    createdAt DATETIME DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS authSessions (
    id VARCHAR(50) PRIMARY KEY,
    tokenHash VARCHAR(64) NOT NULL UNIQUE,
    csrfToken VARCHAR(64) NOT NULL,
    userId VARCHAR(50) NOT NULL,
    expiresAt DATETIME NOT NULL,
    lastActivityAt DATETIME NOT NULL,
    ipAddress VARCHAR(64) DEFAULT NULL,
    userAgent VARCHAR(255) DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    INDEX idx_auth_session_user (userId),
    INDEX idx_auth_session_exp (expiresAt)
);

CREATE TABLE IF NOT EXISTS loginAttempts (
    attemptKey VARCHAR(64) PRIMARY KEY,
    attempts INT NOT NULL DEFAULT 0,
    firstAttemptAt DATETIME NOT NULL,
    lockedUntil DATETIME DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS owners (
    id VARCHAR(50) PRIMARY KEY,
    firstName VARCHAR(100),
    lastName VARCHAR(100),
    email VARCHAR(100),
    phone VARCHAR(50),
    address VARCHAR(255),
    type VARCHAR(20) DEFAULT 'Particulier',
    identityNumber VARCHAR(100) DEFAULT NULL,
    notes TEXT DEFAULT NULL,
    folderFeesPaid DECIMAL(15,2) DEFAULT 0,
    createdAt DATETIME
);

CREATE TABLE IF NOT EXISTS properties (
    id VARCHAR(50) PRIMARY KEY,
    ownerId VARCHAR(50),
    name VARCHAR(255),
    type VARCHAR(50),
    address VARCHAR(255),
    price DECIMAL(15,2),
    description TEXT,
    status VARCHAR(20),
    commissionRate DECIMAL(5,2),
    totalRooms INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tenants (
    id VARCHAR(50) PRIMARY KEY,
    propertyId VARCHAR(50),
    firstName VARCHAR(100),
    lastName VARCHAR(100),
    email VARCHAR(100),
    phone VARCHAR(50),
    startDate DATE,
    endDate DATE DEFAULT NULL,
    status VARCHAR(20) DEFAULT 'Actif',
    rentAmount DECIMAL(15,2),
    initialDeposit DECIMAL(15,2),
    remainingDeposit DECIMAL(15,2),
    lastPaidMonth VARCHAR(7) DEFAULT NULL,
    roomNumber VARCHAR(50) DEFAULT NULL,
    roomLocation TEXT DEFAULT NULL,
    depositSessionId VARCHAR(50) DEFAULT NULL,
    agencyCommission DECIMAL(15,2) DEFAULT 0,
    depositHolder VARCHAR(50) DEFAULT 'agence',
    deductionsByAgency DECIMAL(15,2) DEFAULT 0,
    deductionsByOwner DECIMAL(15,2) DEFAULT 0,
    refundAmount DECIMAL(15,2) DEFAULT 0,
    refundDate DATE DEFAULT NULL,
    refundStatus VARCHAR(50) DEFAULT 'non_restitué',
    roomStatus VARCHAR(50) DEFAULT 'Occupée',
    deletedFromRecovery BOOLEAN DEFAULT 0,
    preservedInSessionIds TEXT DEFAULT NULL,
    electricityMeterInitialized BOOLEAN DEFAULT 0,
    electricityInitialIndex DECIMAL(15,2) DEFAULT NULL,
    electricityLastIndex DECIMAL(15,2) DEFAULT NULL,
    electricityUnitPrice DECIMAL(15,2) DEFAULT NULL,
    waterMeterInitialized BOOLEAN DEFAULT 0,
    waterInitialIndex DECIMAL(15,2) DEFAULT NULL,
    waterLastIndex DECIMAL(15,2) DEFAULT NULL,
    waterUnitPrice DECIMAL(15,2) DEFAULT NULL,
    whatsappPhone VARCHAR(50) DEFAULT '',
    whatsappOptIn BOOLEAN DEFAULT 1,
    whatsappOptOutReason TEXT DEFAULT NULL,
    whatsappConsentUpdatedAt DATETIME DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(100),
    targetPeriod VARCHAR(20),
    startDate DATETIME,
    endDate DATETIME,
    status VARCHAR(20)
);

CREATE TABLE IF NOT EXISTS payments (
    id VARCHAR(50) PRIMARY KEY,
    tenantId VARCHAR(50),
    period VARCHAR(120),
    rentPaid DECIMAL(15,2),
    pitFee DECIMAL(15,2),
    electricityFee DECIMAL(15,2),
    waterFee DECIMAL(15,2),
    amountPaid DECIMAL(15,2),
    date DATETIME,
    status VARCHAR(20),
    method VARCHAR(50),
    sessionId VARCHAR(50),
    extras TEXT,
    previousLastPaidMonth VARCHAR(7) DEFAULT NULL,
    monthsPaid INT DEFAULT 1,
    prorataDays INT DEFAULT NULL,
    collectorId VARCHAR(50) DEFAULT NULL,
    collectorName VARCHAR(120) DEFAULT NULL,
    transactionRef VARCHAR(100) DEFAULT NULL,
    notes TEXT DEFAULT NULL,
    updatedAt DATETIME DEFAULT NULL,
    isPreFinancingReimbursement BOOLEAN DEFAULT 0,
    electricityReadingId VARCHAR(50) DEFAULT NULL,
    waterReadingId VARCHAR(50) DEFAULT NULL,
    electricityFeeSource VARCHAR(20) DEFAULT 'manual',
    waterFeeSource VARCHAR(20) DEFAULT 'manual',
    commissionRate DECIMAL(5,2) DEFAULT NULL,
    commissionAmount DECIMAL(15,2) DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS meterReadings (
    id VARCHAR(50) PRIMARY KEY,
    tenantId VARCHAR(50) NOT NULL,
    propertyId VARCHAR(50) NOT NULL,
    paymentId VARCHAR(50) NOT NULL,
    sessionId VARCHAR(50) NOT NULL,
    meterType VARCHAR(20) NOT NULL,
    previousIndex DECIMAL(15,2) NOT NULL,
    newIndex DECIMAL(15,2) NOT NULL,
    consumption DECIMAL(15,2) NOT NULL,
    unitPrice DECIMAL(15,2) NOT NULL,
    amount DECIMAL(15,2) NOT NULL,
    readingDate DATETIME NOT NULL,
    userId VARCHAR(50) NOT NULL,
    userName VARCHAR(120) DEFAULT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'valide',
    paymentPeriod VARCHAR(120) DEFAULT NULL,
    cancelledAt DATETIME DEFAULT NULL,
    cancelledBy VARCHAR(50) DEFAULT NULL,
    cancellationReason TEXT DEFAULT NULL,
    correctedAt DATETIME DEFAULT NULL,
    correctedBy VARCHAR(50) DEFAULT NULL,
    correctionReason TEXT DEFAULT NULL,
    INDEX idx_meter_tenant_type (tenantId, meterType),
    INDEX idx_meter_payment (paymentId)
);

CREATE TABLE IF NOT EXISTS meterTariffs (
    id VARCHAR(50) PRIMARY KEY,
    tenantId VARCHAR(50) NOT NULL,
    meterType VARCHAR(20) NOT NULL,
    unitPrice DECIMAL(15,2) NOT NULL,
    effectiveFrom DATETIME NOT NULL,
    effectiveTo DATETIME DEFAULT NULL,
    changedBy VARCHAR(50) NOT NULL,
    changedByName VARCHAR(120) DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    reason TEXT DEFAULT NULL,
    INDEX idx_tariff_tenant_type (tenantId, meterType)
);

CREATE TABLE IF NOT EXISTS meterAuditLogs (
    id VARCHAR(50) PRIMARY KEY,
    action VARCHAR(50) NOT NULL,
    tenantId VARCHAR(50) NOT NULL,
    meterType VARCHAR(20) NOT NULL,
    readingId VARCHAR(50) DEFAULT NULL,
    paymentId VARCHAR(50) DEFAULT NULL,
    previousValue TEXT DEFAULT NULL,
    newValue TEXT DEFAULT NULL,
    userId VARCHAR(50) NOT NULL,
    userName VARCHAR(120) DEFAULT NULL,
    reason TEXT DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    INDEX idx_audit_tenant (tenantId)
);

CREATE TABLE IF NOT EXISTS expenses (
    id VARCHAR(50) PRIMARY KEY,
    propertyId VARCHAR(50) DEFAULT NULL,
    tenantId VARCHAR(50) DEFAULT NULL,
    roomId VARCHAR(120) DEFAULT NULL,
    roomNumber VARCHAR(50) DEFAULT NULL,
    roomLabel VARCHAR(255) DEFAULT NULL,
    expenseScope VARCHAR(20) DEFAULT 'room',
    sessionId VARCHAR(50) DEFAULT '',
    description TEXT,
    amount DECIMAL(15,2),
    date DATETIME,
    createdBy VARCHAR(50) DEFAULT NULL,
    createdByName VARCHAR(120) DEFAULT NULL,
    INDEX idx_expenses_property (propertyId),
    INDEX idx_expenses_session (sessionId),
    INDEX idx_expenses_room (roomId)
);

CREATE TABLE IF NOT EXISTS agencyExpenses (
    id VARCHAR(50) PRIMARY KEY,
    sessionId VARCHAR(50),
    type VARCHAR(255),
    amount DECIMAL(15,2),
    date DATETIME
);

CREATE TABLE IF NOT EXISTS depositRefunds (
    id VARCHAR(50) PRIMARY KEY,
    tenantId VARCHAR(50) NOT NULL,
    sessionId VARCHAR(50) NOT NULL,
    amount DECIMAL(15,2) NOT NULL,
    date DATETIME NOT NULL,
    notes TEXT DEFAULT NULL,
    INDEX idx_refunds_tenant (tenantId),
    INDEX idx_refunds_session (sessionId)
);

CREATE TABLE IF NOT EXISTS ownerPayments (
    id VARCHAR(50) PRIMARY KEY,
    ownerId VARCHAR(50),
    sessionId VARCHAR(50),
    amount DECIMAL(15,2),
    date DATETIME,
    method VARCHAR(50),
    notes TEXT
);

CREATE TABLE IF NOT EXISTS preFinancings (
    id VARCHAR(50) PRIMARY KEY,
    ownerId VARCHAR(50),
    sessionId VARCHAR(50),
    tenantId VARCHAR(50) DEFAULT NULL,
    propertyId VARCHAR(50) DEFAULT NULL,
    amount DECIMAL(15,2),
    grossAmount DECIMAL(15,2) DEFAULT NULL,
    commissionRate DECIMAL(5,2) DEFAULT NULL,
    commissionAmount DECIMAL(15,2) DEFAULT NULL,
    netAmount DECIMAL(15,2) DEFAULT NULL,
    date DATETIME,
    totalTenants INT DEFAULT NULL,
    paidCount INT DEFAULT NULL,
    unpaidCount INT DEFAULT NULL,
    status VARCHAR(20) DEFAULT 'actif',
    regularizedAt DATETIME DEFAULT NULL,
    regularizedPaymentId VARCHAR(50) DEFAULT NULL,
    previousLastPaidMonth VARCHAR(7) DEFAULT NULL,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS documentTemplates (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    type VARCHAR(50) NOT NULL,
    content LONGTEXT NOT NULL
);

-- MODULE WHATSAPP BUSINESS API (TWILIO) - AUCUN SECRET EN CLAIR DANS LA BASE
CREATE TABLE IF NOT EXISTS whatsappSettings (
    id INT PRIMARY KEY,
    whatsappFrom VARCHAR(50) DEFAULT '',
    statusCallbackUrl VARCHAR(500) DEFAULT '',
    inboundCallbackUrl VARCHAR(500) DEFAULT '',
    connectionStatus VARCHAR(40) DEFAULT 'not_configured',
    senderValidationStatus VARCHAR(40) DEFAULT 'unverified',
    lastError TEXT DEFAULT NULL,
    lastTestedAt DATETIME DEFAULT NULL,
    inboundWebhookEnabled BOOLEAN DEFAULT 1,
    pricingConfigured BOOLEAN DEFAULT 0,
    twilioUnitFee DECIMAL(15,4) DEFAULT NULL,
    metaTemplateUnitFee DECIMAL(15,4) DEFAULT NULL,
    extraUnitFee DECIMAL(15,4) DEFAULT NULL,
    pricingCurrency VARCHAR(20) DEFAULT 'FCFA',
    updatedAt DATETIME DEFAULT NULL
);

CREATE TABLE IF NOT EXISTS whatsappTemplates (
    id VARCHAR(50) PRIMARY KEY,
    contentSid VARCHAR(100) NOT NULL,
    name VARCHAR(150) NOT NULL,
    templateType VARCHAR(50) NOT NULL,
    category VARCHAR(50) NOT NULL DEFAULT 'UTILITY',
    language VARCHAR(20) NOT NULL DEFAULT 'fr',
    bodyPreview TEXT NOT NULL,
    variablesMapping TEXT NOT NULL,
    approvalStatus VARCHAR(30) NOT NULL DEFAULT 'pending',
    rejectionReason TEXT DEFAULT NULL,
    approvalCheckedAt DATETIME DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    updatedAt DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS whatsappCampaigns (
    id VARCHAR(50) PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    selectionMode VARCHAR(50) NOT NULL,
    selectionFilter TEXT DEFAULT NULL,
    messageMode VARCHAR(20) NOT NULL DEFAULT 'template',
    templateId VARCHAR(50) DEFAULT NULL,
    templateName VARCHAR(150) DEFAULT NULL,
    contentSid VARCHAR(100) DEFAULT NULL,
    messageTemplate LONGTEXT NOT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'queued',
    totalRecipients INT NOT NULL DEFAULT 0,
    pendingCount INT NOT NULL DEFAULT 0,
    sendingCount INT NOT NULL DEFAULT 0,
    sentCount INT NOT NULL DEFAULT 0,
    deliveredCount INT NOT NULL DEFAULT 0,
    readCount INT NOT NULL DEFAULT 0,
    failedCount INT NOT NULL DEFAULT 0,
    invalidCount INT NOT NULL DEFAULT 0,
    excludedCount INT NOT NULL DEFAULT 0,
    cancelledCount INT NOT NULL DEFAULT 0,
    estimatedTwilioCost DECIMAL(15,4) DEFAULT NULL,
    estimatedMetaCost DECIMAL(15,4) DEFAULT NULL,
    estimatedExtraCost DECIMAL(15,4) DEFAULT NULL,
    estimatedTotalCost DECIMAL(15,4) DEFAULT NULL,
    costCurrency VARCHAR(20) DEFAULT 'FCFA',
    createdBy VARCHAR(50) NOT NULL,
    createdByName VARCHAR(120) DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    startedAt DATETIME DEFAULT NULL,
    completedAt DATETIME DEFAULT NULL,
    updatedAt DATETIME NOT NULL,
    INDEX idx_wa_camp_status (status)
);

CREATE TABLE IF NOT EXISTS whatsappMessages (
    id VARCHAR(50) PRIMARY KEY,
    campaignId VARCHAR(50) NOT NULL,
    tenantId VARCHAR(50) NOT NULL,
    recipientName VARCHAR(200) NOT NULL,
    rawPhone VARCHAR(50) DEFAULT '',
    formattedPhone VARCHAR(50) DEFAULT '',
    renderedBody LONGTEXT NOT NULL,
    contentVariables TEXT DEFAULT NULL,
    twilioMessageSid VARCHAR(100) DEFAULT NULL,
    twilioInitialStatus VARCHAR(40) DEFAULT NULL,
    status VARCHAR(30) NOT NULL DEFAULT 'pending',
    exclusionReason VARCHAR(255) DEFAULT NULL,
    errorCode VARCHAR(50) DEFAULT NULL,
    errorReason TEXT DEFAULT NULL,
    retryCount INT NOT NULL DEFAULT 0,
    sentAt DATETIME DEFAULT NULL,
    deliveredAt DATETIME DEFAULT NULL,
    readAt DATETIME DEFAULT NULL,
    createdAt DATETIME NOT NULL,
    updatedAt DATETIME NOT NULL,
    INDEX idx_wa_msg_campaign (campaignId),
    INDEX idx_wa_msg_sid (twilioMessageSid),
    INDEX idx_wa_msg_status (campaignId, status)
);

CREATE TABLE IF NOT EXISTS whatsappConversations (
    tenantId VARCHAR(50) PRIMARY KEY,
    formattedPhone VARCHAR(50) NOT NULL,
    lastInboundAt DATETIME DEFAULT NULL,
    lastInboundBody TEXT DEFAULT NULL,
    lastOutboundAt DATETIME DEFAULT NULL,
    updatedAt DATETIME NOT NULL,
    INDEX idx_wa_conv_phone (formattedPhone)
);

CREATE TABLE IF NOT EXISTS whatsappWebhookEvents (
    id VARCHAR(50) PRIMARY KEY,
    dedupeKey VARCHAR(191) NOT NULL UNIQUE,
    eventType VARCHAR(30) NOT NULL,
    twilioMessageSid VARCHAR(100) DEFAULT NULL,
    messageStatus VARCHAR(40) DEFAULT NULL,
    receivedAt DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS agencyLicenseState (
    id INT PRIMARY KEY,
    installationUuid VARCHAR(64) NOT NULL,
    apiToken VARCHAR(128) NOT NULL,
    installKind VARCHAR(20) NOT NULL DEFAULT 'new',
    registeredCentrally TINYINT(1) NOT NULL DEFAULT 0,
    transitionStartedAt DATETIME DEFAULT NULL,
    transitionEndsAt DATETIME DEFAULT NULL,
    lastSyncAt DATETIME DEFAULT NULL,
    lastVerifiedAt DATETIME DEFAULT NULL,
    lastSyncError TEXT DEFAULT NULL,
    installationStatus VARCHAR(30) NOT NULL DEFAULT 'pending',
    licenseKey VARCHAR(64) DEFAULT '',
    licenseStatus VARCHAR(30) NOT NULL DEFAULT 'pending_activation',
    planName VARCHAR(120) DEFAULT '',
    expiresAt DATETIME DEFAULT NULL,
    offlineGraceHours INT NOT NULL DEFAULT 168,
    offlineGraceUntil DATETIME DEFAULT NULL,
    suspensionReason TEXT DEFAULT NULL,
    allowedModulesJson TEXT DEFAULT NULL,
    signedPayloadJson LONGTEXT DEFAULT NULL,
    signedSignature TEXT DEFAULT NULL,
    supportJson TEXT DEFAULT NULL,
    updatedAt DATETIME NOT NULL
);

-- DONNÉES INITIALES (Mono-Agence)
INSERT IGNORE INTO agency (id, name, address, country, city, currency, phonePrefix, phone, email, website)
VALUES (1, 'GESIMMO Pro', '', '', '', 'FCFA', '', '', '', '');

-- Aucun compte administrateur avec mot de passe par défaut n'est inséré ici :
-- Le compte administrateur initial est généré avec un mot de passe aléatoire unique
-- lors de l'assistant de première installation (/api/auth/setupAdmin) ou via php scripts/setup_admin.php.
