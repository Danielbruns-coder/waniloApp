<?php
ob_start();
require_once __DIR__ . '/config/bootstrap.php';
require_once __DIR__ . '/services/php/AuthService.php';
require_once __DIR__ . '/services/php/TwilioWhatsAppService.php';
require_once __DIR__ . '/services/php/VisualIdentityService.php';
require_once __DIR__ . '/services/php/CentralLicenseClientService.php';

$config = gesimmoLoadConfig();
gesimmoSendSecurityHeaders();

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

try {
    $pdo = gesimmoCreatePdo($config);

    // Lecture unique des tables et colonnes existantes pour éviter ~90 DDL inutiles par requête
    $existingCols = [];
    $periodMaxLen = 120;
    try {
        $colRows = $pdo->query("SELECT TABLE_NAME, COLUMN_NAME, CHARACTER_MAXIMUM_LENGTH FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = DATABASE()")->fetchAll(PDO::FETCH_ASSOC);
        foreach ($colRows as $cr) {
            $tKey = strtolower((string)($cr['TABLE_NAME'] ?? ''));
            $cKey = strtolower((string)($cr['COLUMN_NAME'] ?? ''));
            if ($tKey !== '' && $cKey !== '') {
                $existingCols[$tKey][$cKey] = true;
                if ($tKey === 'payments' && $cKey === 'period' && isset($cr['CHARACTER_MAXIMUM_LENGTH'])) {
                    $periodMaxLen = (int)$cr['CHARACTER_MAXIMUM_LENGTH'];
                }
            }
        }
    } catch (\Throwable $e) {
        $existingCols = [];
    }

    // Création automatique des tables mono-agence si absentes
    if (!isset($existingCols['agency'])) {
        $pdo->exec("CREATE TABLE IF NOT EXISTS agency (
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
        )");
    }

    $tableDdls = [
        'users' => "CREATE TABLE IF NOT EXISTS users (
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
        )",
        'authsessions' => "CREATE TABLE IF NOT EXISTS authSessions (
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
        )",
        'loginattempts' => "CREATE TABLE IF NOT EXISTS loginAttempts (
            attemptKey VARCHAR(64) PRIMARY KEY,
            attempts INT NOT NULL DEFAULT 0,
            firstAttemptAt DATETIME NOT NULL,
            lockedUntil DATETIME DEFAULT NULL
        )",
        'owners' => "CREATE TABLE IF NOT EXISTS owners (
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
        )",
        'properties' => "CREATE TABLE IF NOT EXISTS properties (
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
        )",
        'tenants' => "CREATE TABLE IF NOT EXISTS tenants (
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
        )",
        'sessions' => "CREATE TABLE IF NOT EXISTS sessions (
            id VARCHAR(50) PRIMARY KEY,
            name VARCHAR(100),
            targetPeriod VARCHAR(20),
            startDate DATETIME,
            endDate DATETIME,
            status VARCHAR(20)
        )",
        'payments' => "CREATE TABLE IF NOT EXISTS payments (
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
        )",
        'meterreadings' => "CREATE TABLE IF NOT EXISTS meterReadings (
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
        )",
        'metertariffs' => "CREATE TABLE IF NOT EXISTS meterTariffs (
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
        )",
        'meterauditlogs' => "CREATE TABLE IF NOT EXISTS meterAuditLogs (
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
        )",
        'expenses' => "CREATE TABLE IF NOT EXISTS expenses (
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
        )",
        'agencyexpenses' => "CREATE TABLE IF NOT EXISTS agencyExpenses (
            id VARCHAR(50) PRIMARY KEY,
            sessionId VARCHAR(50),
            type VARCHAR(255),
            amount DECIMAL(15,2),
            date DATETIME
        )",
        'depositrefunds' => "CREATE TABLE IF NOT EXISTS depositRefunds (
            id VARCHAR(50) PRIMARY KEY,
            tenantId VARCHAR(50) NOT NULL,
            sessionId VARCHAR(50) NOT NULL,
            amount DECIMAL(15,2) NOT NULL,
            date DATETIME NOT NULL,
            notes TEXT DEFAULT NULL,
            INDEX idx_refunds_tenant (tenantId),
            INDEX idx_refunds_session (sessionId)
        )",
        'ownerpayments' => "CREATE TABLE IF NOT EXISTS ownerPayments (
            id VARCHAR(50) PRIMARY KEY,
            ownerId VARCHAR(50),
            sessionId VARCHAR(50),
            amount DECIMAL(15,2),
            date DATETIME,
            method VARCHAR(50),
            notes TEXT
        )",
        'prefinancings' => "CREATE TABLE IF NOT EXISTS preFinancings (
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
        )",
        'documenttemplates' => "CREATE TABLE IF NOT EXISTS documentTemplates (
            id VARCHAR(50) PRIMARY KEY,
            name VARCHAR(255) NOT NULL,
            type VARCHAR(50) NOT NULL,
            content LONGTEXT NOT NULL
        )",
        'whatsappsettings' => "CREATE TABLE IF NOT EXISTS whatsappSettings (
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
        )",
        'whatsapptemplates' => "CREATE TABLE IF NOT EXISTS whatsappTemplates (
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
        )",
        'whatsappcampaigns' => "CREATE TABLE IF NOT EXISTS whatsappCampaigns (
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
        )",
        'whatsappmessages' => "CREATE TABLE IF NOT EXISTS whatsappMessages (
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
        )",
        'whatsappconversations' => "CREATE TABLE IF NOT EXISTS whatsappConversations (
            tenantId VARCHAR(50) PRIMARY KEY,
            formattedPhone VARCHAR(50) NOT NULL,
            lastInboundAt DATETIME DEFAULT NULL,
            lastInboundBody TEXT DEFAULT NULL,
            lastOutboundAt DATETIME DEFAULT NULL,
            updatedAt DATETIME NOT NULL,
            INDEX idx_wa_conv_phone (formattedPhone)
        )",
        'whatsappwebhookevents' => "CREATE TABLE IF NOT EXISTS whatsappWebhookEvents (
            id VARCHAR(50) PRIMARY KEY,
            dedupeKey VARCHAR(191) NOT NULL UNIQUE,
            eventType VARCHAR(30) NOT NULL,
            twilioMessageSid VARCHAR(100) DEFAULT NULL,
            messageStatus VARCHAR(40) DEFAULT NULL,
            receivedAt DATETIME NOT NULL
        )",
        'agencylicensestate' => "CREATE TABLE IF NOT EXISTS agencyLicenseState (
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
        )",
    ];
    foreach ($tableDdls as $tKey => $ddl) {
        if (!isset($existingCols[$tKey])) {
            $pdo->exec($ddl);
        }
    }

    // Mises à niveau automatiques sûres des colonnes V1
    $safeAlters = [
        'users' => [
            'email' => "VARCHAR(150) DEFAULT ''",
            'canAccessClosedSessions' => 'BOOLEAN DEFAULT 0',
            'mustChangePassword' => 'BOOLEAN DEFAULT 0',
            'isActive' => 'BOOLEAN DEFAULT 1',
            'lastLoginAt' => 'DATETIME DEFAULT NULL',
            'updatedAt' => 'DATETIME DEFAULT NULL',
            'createdAt' => 'DATETIME DEFAULT NULL',
        ],
        'owners' => [
            'type' => "VARCHAR(20) DEFAULT 'Particulier'",
            'identityNumber' => 'VARCHAR(100) DEFAULT NULL',
            'notes' => 'TEXT DEFAULT NULL',
            'folderFeesPaid' => 'DECIMAL(15,2) DEFAULT 0',
        ],
        'properties' => [
            'totalRooms' => 'INT DEFAULT 0',
        ],
        'tenants' => [
            'lastPaidMonth' => 'VARCHAR(7) DEFAULT NULL',
            'status' => "VARCHAR(20) DEFAULT 'Actif'",
            'endDate' => 'DATE DEFAULT NULL',
            'roomNumber' => 'VARCHAR(50) DEFAULT NULL',
            'roomLocation' => 'TEXT DEFAULT NULL',
            'depositSessionId' => 'VARCHAR(50) DEFAULT NULL',
            'agencyCommission' => 'DECIMAL(15,2) DEFAULT 0',
            'depositHolder' => "VARCHAR(50) DEFAULT 'agence'",
            'deductionsByAgency' => 'DECIMAL(15,2) DEFAULT 0',
            'deductionsByOwner' => 'DECIMAL(15,2) DEFAULT 0',
            'refundAmount' => 'DECIMAL(15,2) DEFAULT 0',
            'refundDate' => 'DATE DEFAULT NULL',
            'refundStatus' => "VARCHAR(50) DEFAULT 'non_restitué'",
            'roomStatus' => "VARCHAR(50) DEFAULT 'Occupée'",
            'deletedFromRecovery' => 'BOOLEAN DEFAULT 0',
            'preservedInSessionIds' => 'TEXT DEFAULT NULL',
            'electricityMeterInitialized' => 'BOOLEAN DEFAULT 0',
            'electricityInitialIndex' => 'DECIMAL(15,2) DEFAULT NULL',
            'electricityLastIndex' => 'DECIMAL(15,2) DEFAULT NULL',
            'electricityUnitPrice' => 'DECIMAL(15,2) DEFAULT NULL',
            'waterMeterInitialized' => 'BOOLEAN DEFAULT 0',
            'waterInitialIndex' => 'DECIMAL(15,2) DEFAULT NULL',
            'waterLastIndex' => 'DECIMAL(15,2) DEFAULT NULL',
            'waterUnitPrice' => 'DECIMAL(15,2) DEFAULT NULL',
            'whatsappPhone' => "VARCHAR(50) DEFAULT ''",
            'whatsappOptIn' => 'BOOLEAN DEFAULT 1',
            'whatsappOptOutReason' => 'TEXT DEFAULT NULL',
            'whatsappConsentUpdatedAt' => 'DATETIME DEFAULT NULL',
        ],
        'payments' => [
            'previousLastPaidMonth' => 'VARCHAR(7) DEFAULT NULL',
            'monthsPaid' => 'INT DEFAULT 1',
            'prorataDays' => 'INT DEFAULT NULL',
            'collectorId' => 'VARCHAR(50) DEFAULT NULL',
            'collectorName' => 'VARCHAR(120) DEFAULT NULL',
            'transactionRef' => 'VARCHAR(100) DEFAULT NULL',
            'notes' => 'TEXT DEFAULT NULL',
            'updatedAt' => 'DATETIME DEFAULT NULL',
            'isPreFinancingReimbursement' => 'BOOLEAN DEFAULT 0',
            'electricityReadingId' => 'VARCHAR(50) DEFAULT NULL',
            'waterReadingId' => 'VARCHAR(50) DEFAULT NULL',
            'electricityFeeSource' => "VARCHAR(20) DEFAULT 'manual'",
            'waterFeeSource' => "VARCHAR(20) DEFAULT 'manual'",
            'commissionRate' => 'DECIMAL(5,2) DEFAULT NULL',
            'commissionAmount' => 'DECIMAL(15,2) DEFAULT NULL',
        ],
        'expenses' => [
            'propertyId' => 'VARCHAR(50) DEFAULT NULL',
            'roomId' => 'VARCHAR(120) DEFAULT NULL',
            'roomNumber' => 'VARCHAR(50) DEFAULT NULL',
            'roomLabel' => 'VARCHAR(255) DEFAULT NULL',
            'expenseScope' => "VARCHAR(20) DEFAULT 'room'",
            'createdBy' => 'VARCHAR(50) DEFAULT NULL',
            'createdByName' => 'VARCHAR(120) DEFAULT NULL',
        ],
        'preFinancings' => [
            'tenantId' => 'VARCHAR(50) DEFAULT NULL',
            'propertyId' => 'VARCHAR(50) DEFAULT NULL',
            'grossAmount' => 'DECIMAL(15,2) DEFAULT NULL',
            'commissionRate' => 'DECIMAL(5,2) DEFAULT NULL',
            'commissionAmount' => 'DECIMAL(15,2) DEFAULT NULL',
            'netAmount' => 'DECIMAL(15,2) DEFAULT NULL',
            'totalTenants' => 'INT DEFAULT NULL',
            'paidCount' => 'INT DEFAULT NULL',
            'unpaidCount' => 'INT DEFAULT NULL',
            'status' => "VARCHAR(20) DEFAULT 'actif'",
            'regularizedAt' => 'DATETIME DEFAULT NULL',
            'regularizedPaymentId' => 'VARCHAR(50) DEFAULT NULL',
            'previousLastPaidMonth' => 'VARCHAR(7) DEFAULT NULL',
            'notes' => 'TEXT',
        ],
        'agency' => [
            'country' => "VARCHAR(100) DEFAULT ''",
            'city' => "VARCHAR(100) DEFAULT ''",
            'currency' => "VARCHAR(20) DEFAULT 'FCFA'",
            'phonePrefix' => "VARCHAR(20) DEFAULT ''",
            'tradeRegister' => 'VARCHAR(80) DEFAULT NULL',
            'ifu' => 'VARCHAR(80) DEFAULT NULL',
            'depositMandatory' => 'BOOLEAN DEFAULT 0',
            'reminderEnabled' => 'BOOLEAN DEFAULT 0',
            'reminderDaysBefore' => 'INT DEFAULT 3',
            'reminderCount' => 'INT DEFAULT 1',
            'twilioAccountSid' => "VARCHAR(32) DEFAULT ''",
            'twilioAuthToken' => "VARCHAR(32) DEFAULT ''",
            'twilioPhoneNumber' => "VARCHAR(50) DEFAULT ''",
            'pitFeeLabel' => "VARCHAR(80) DEFAULT 'Fosse / Ordures'",
            'commissionRate' => 'DECIMAL(5,2) DEFAULT 10.00',
            'showReversementsHistory' => 'BOOLEAN DEFAULT 1',
            'showExpensesTotalInRecovery' => 'BOOLEAN DEFAULT 1',
            'showCommissionsTotalInRecovery' => 'BOOLEAN DEFAULT 1',
            'showTenantPayments' => 'BOOLEAN DEFAULT 1',
            'showAgencyAdvances' => 'BOOLEAN DEFAULT 1',
            'showExpectedRentTotal' => 'BOOLEAN DEFAULT 1',
            'showCollectedRentTotal' => 'BOOLEAN DEFAULT 1',
            'showDirectTenantCollections' => 'BOOLEAN DEFAULT 1',
            'showChargesTotal' => 'BOOLEAN DEFAULT 1',
            'showDepositsTotal' => 'BOOLEAN DEFAULT 1',
            'showRentPaidByDeposit' => 'BOOLEAN DEFAULT 1',
            'showCautionDeductions' => 'BOOLEAN DEFAULT 1',
            'showEmptyRoomsInRecovery' => 'BOOLEAN DEFAULT 0',
            'showDeletedTenantsInRecovery' => 'BOOLEAN DEFAULT 0',
            'showRoomCountsInRecovery' => 'BOOLEAN DEFAULT 1',
            'ownerFolderFeeMandatory' => 'BOOLEAN DEFAULT 1',
            'electricityMeterEnabled' => 'BOOLEAN DEFAULT 0',
            'waterMeterEnabled' => 'BOOLEAN DEFAULT 0',
            'recoveryColumns' => 'TEXT DEFAULT NULL',
            'signatureImage' => 'LONGTEXT DEFAULT NULL',
            'stampImage' => 'LONGTEXT DEFAULT NULL',
        ],
    ];

    foreach ($safeAlters as $table => $cols) {
        $tKey = strtolower($table);
        foreach ($cols as $col => $def) {
            $cKey = strtolower($col);
            if (!empty($existingCols[$tKey][$cKey])) {
                continue;
            }
            try {
                $pdo->exec("ALTER TABLE $table ADD COLUMN $col $def");
            } catch (\Throwable $e) {}
        }
    }
    if ($periodMaxLen < 120) {
        try { $pdo->exec("ALTER TABLE payments MODIFY COLUMN period VARCHAR(120)"); } catch (\Throwable $e) {}
    }

    // Rétrocompatibilité des anciennes dépenses (exécuté uniquement si nécessaire)
    try {
        $needsExpenseBackfill = $pdo->query("SELECT 1 FROM expenses WHERE expenseScope IS NULL OR expenseScope = '' LIMIT 1")->fetchColumn();
        if ($needsExpenseBackfill) {
            $pdo->exec("UPDATE expenses e LEFT JOIN tenants t ON e.tenantId = t.id SET e.propertyId = COALESCE(NULLIF(e.propertyId, ''), t.propertyId), e.roomNumber = COALESCE(NULLIF(e.roomNumber, ''), t.roomNumber), e.expenseScope = COALESCE(NULLIF(e.expenseScope, ''), 'room') WHERE e.tenantId IS NOT NULL AND e.tenantId != '' AND (e.propertyId IS NULL OR e.propertyId = '' OR e.expenseScope IS NULL OR e.expenseScope = '')");
            $pdo->exec("UPDATE expenses SET expenseScope = 'room' WHERE (expenseScope IS NULL OR expenseScope = '') AND tenantId IS NOT NULL AND tenantId != ''");
            $pdo->exec("UPDATE expenses SET expenseScope = 'property' WHERE (expenseScope IS NULL OR expenseScope = '')");
        }
    } catch (\Throwable $e) {}

    $auth = new AuthService($pdo, $config);
    $whatsappService = new TwilioWhatsAppService($pdo, $config, __DIR__);
    $visualIdentityService = new VisualIdentityService($config);
    $licenseClient = new CentralLicenseClientService($pdo, $config, __DIR__);

    // Initialisation neutre de la fiche agence si base vierge (aucun compte admin par défaut en clair)
    if ((int)$pdo->query("SELECT COUNT(*) FROM agency")->fetchColumn() === 0) {
        $pdo->prepare("INSERT INTO agency (id, name, address, country, city, currency, phonePrefix, phone, email, website) VALUES (1, 'GESIMMO Pro', '', '', '', 'FCFA', '', '', '', '')")->execute();
    }
} catch (PDOException $e) {
    error_log("Database Error: " . $e->getMessage());
    gesimmoJson(500, ["code" => "DB_SCHEMA_ERROR", "message" => "Erreur de base de données"]);
} catch (\Throwable $e) {
    error_log("General Error: " . $e->getMessage());
    gesimmoJson(500, ["message" => "Erreur serveur"]);
}

function sendSms($sid, $token, $from, $to, $message) {
    $url = "https://api.twilio.com/2010-04-01/Accounts/$sid/Messages.json";
    $data = [
        'From' => $from,
        'To' => $to,
        'Body' => $message
    ];
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_POST, 1);
    curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($data));
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_USERPWD, "$sid:$token");
    $result = curl_exec($ch);
    curl_close($ch);
    return $result;
}

function formatAgencyRow(?array $data, bool $includeSecrets = true): array {
    if (!$data) {
        return ['name' => 'GESIMMO Pro', 'logo' => '', 'currency' => 'FCFA'];
    }
    $data['country'] = (string)($data['country'] ?? '');
    $data['city'] = (string)($data['city'] ?? '');
    $data['currency'] = trim((string)($data['currency'] ?? '')) ?: 'FCFA';
    $data['phonePrefix'] = (string)($data['phonePrefix'] ?? '');
    $data['reminderEnabled'] = !empty($data['reminderEnabled']);
    $data['reminderDaysBefore'] = (int)($data['reminderDaysBefore'] ?? 3);
    $data['reminderCount'] = (int)($data['reminderCount'] ?? 1);
    $data['depositMandatory'] = !empty($data['depositMandatory']);
    $data['commissionRate'] = isset($data['commissionRate']) ? (float)$data['commissionRate'] : 10.0;
    $data['showReversementsHistory'] = isset($data['showReversementsHistory']) ? (bool)$data['showReversementsHistory'] : true;
    $data['showExpensesTotalInRecovery'] = isset($data['showExpensesTotalInRecovery']) ? (bool)$data['showExpensesTotalInRecovery'] : true;
    $data['showCommissionsTotalInRecovery'] = isset($data['showCommissionsTotalInRecovery']) ? (bool)$data['showCommissionsTotalInRecovery'] : true;
    $data['showTenantPayments'] = isset($data['showTenantPayments']) ? (bool)$data['showTenantPayments'] : true;
    $data['showAgencyAdvances'] = isset($data['showAgencyAdvances']) ? (bool)$data['showAgencyAdvances'] : true;
    $data['showExpectedRentTotal'] = isset($data['showExpectedRentTotal']) ? (bool)$data['showExpectedRentTotal'] : true;
    $data['showCollectedRentTotal'] = isset($data['showCollectedRentTotal']) ? (bool)$data['showCollectedRentTotal'] : true;
    $data['showDirectTenantCollections'] = isset($data['showDirectTenantCollections']) ? (bool)$data['showDirectTenantCollections'] : true;
    $data['showChargesTotal'] = isset($data['showChargesTotal']) ? (bool)$data['showChargesTotal'] : true;
    $data['showDepositsTotal'] = isset($data['showDepositsTotal']) ? (bool)$data['showDepositsTotal'] : true;
    $data['showRentPaidByDeposit'] = isset($data['showRentPaidByDeposit']) ? (bool)$data['showRentPaidByDeposit'] : true;
    $data['showCautionDeductions'] = isset($data['showCautionDeductions']) ? (bool)$data['showCautionDeductions'] : true;
    $data['showEmptyRoomsInRecovery'] = !empty($data['showEmptyRoomsInRecovery']);
    $data['showDeletedTenantsInRecovery'] = !empty($data['showDeletedTenantsInRecovery']);
    $data['showRoomCountsInRecovery'] = isset($data['showRoomCountsInRecovery']) ? (bool)$data['showRoomCountsInRecovery'] : true;
    $data['ownerFolderFeeMandatory'] = isset($data['ownerFolderFeeMandatory']) ? (bool)$data['ownerFolderFeeMandatory'] : true;
    $data['electricityMeterEnabled'] = !empty($data['electricityMeterEnabled']);
    $data['waterMeterEnabled'] = !empty($data['waterMeterEnabled']);
    if (!empty($data['recoveryColumns']) && is_string($data['recoveryColumns'])) {
        $decoded = json_decode($data['recoveryColumns'], true);
        if (is_array($decoded)) {
            $data['recoveryColumns'] = $decoded;
        }
    }
    $data['signatureImage'] = (string)($data['signatureImage'] ?? '');
    $data['stampImage'] = (string)($data['stampImage'] ?? '');
    $data['twilioAccountSid'] = '';
    $data['twilioAuthToken'] = '';
    return $data;
}

$route = $_GET['route'] ?? '';
$id = $_GET['id'] ?? null;
$method = $_SERVER['REQUEST_METHOD'];
$rawInput = file_get_contents('php://input');
$input = $rawInput ? json_decode($rawInput, true) : [];
if (!is_array($input)) $input = [];

if (strpos($route, '&id=') !== false) {
    $parts = explode('&id=', $route, 2);
    $route = $parts[0];
    if (!$id && isset($parts[1])) {
        $id = strtok($parts[1], '&');
    }
} elseif (strpos($route, '?id=') !== false) {
    $parts = explode('?id=', $route, 2);
    $route = $parts[0];
    if (!$id && isset($parts[1])) {
        $id = strtok($parts[1], '&');
    }
}
$qPos = strpos($route, '?');
if ($qPos !== false) {
    $route = substr($route, 0, $qPos);
}
$route = trim((string)$route, '/');
$id = $id ?? $_GET['id'] ?? ($input['id'] ?? null);

try {
// Routes publiques d'authentification et identité visuelle
if ($route === 'agency/public' && $method === 'GET') {
    $row = $pdo->query("SELECT name, logo FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
    $needsSetup = ((int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn() === 0);
    $licStatus = $licenseClient->getStatus(false, 'verify');
    gesimmoJson(200, [
        'name' => $row['name'] ?? 'GESIMMO Pro',
        'logo' => $row['logo'] ?? '',
        'needsInitialSetup' => $needsSetup,
        'licenseStatus' => $licStatus,
    ]);
}

if ($route === 'license/public-sync' && ($method === 'GET' || $method === 'POST')) {
    $licStatus = $licenseClient->syncWithCentral(true, 'verify');
    $needsSetup = ((int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn() === 0);
    gesimmoJson(200, [
        'licenseStatus' => $licStatus,
        'needsInitialSetup' => $needsSetup,
    ]);
}

if ($route === 'auth/me' && $method === 'GET') {
    $brand = $pdo->query("SELECT name, logo FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
    $needsSetup = ((int)$pdo->query("SELECT COUNT(*) FROM users")->fetchColumn() === 0);
    $session = $auth->getCurrentSession();
    $licStatus = $licenseClient->getStatus(false, $session ? 'heartbeat' : 'verify');
    gesimmoJson(200, [
        'authenticated' => (bool)$session,
        'user' => $session ? $auth->buildSessionUser($session) : null,
        'csrfToken' => $session['csrfToken'] ?? null,
        'needsInitialSetup' => $needsSetup,
        'canInitializeAdmin' => ($needsSetup && empty($licStatus['blocked'])),
        'licenseStatus' => $licStatus,
        'agencyBranding' => [
            'name' => $brand['name'] ?? 'GESIMMO Pro',
            'logo' => $brand['logo'] ?? '',
            'needsInitialSetup' => $needsSetup,
        ],
    ]);
}

if ($route === 'auth/setupAdmin' && $method === 'POST') {
    $licenseClient->requireActiveInstallation(true);
    gesimmoJson(200, $auth->setupInitialAdmin($input));
}

if ($route === 'auth/login' && $method === 'POST') {
    $loginResult = $auth->login($input);
    $licStatus = $licenseClient->syncWithCentral(true, 'heartbeat');
    $loginResult['licenseStatus'] = $licStatus;
    gesimmoJson(200, $loginResult);
}

if ($route === 'auth/logout' && $method === 'POST') {
    $session = $auth->getCurrentSession();
    $auth->logout($session);
    gesimmoJson(200, ['success' => true]);
}

// Webhooks publics Twilio (authentification stricte HMAC-SHA1 X-Twilio-Signature, sans session/CSRF)
if ($route === 'webhooks/twilio/status' && $method === 'POST') {
    $licenseClient->requireModule('whatsappCampaigns');
    $formParams = $_POST;
    if (empty($formParams) && $rawInput) {
        parse_str($rawInput, $formParams);
    }
    $secrets = $whatsappService->getSecrets();
    $sig = (string)($_SERVER['HTTP_X_TWILIO_SIGNATURE'] ?? '');
    $cfg = $whatsappService->getPublicConfig();
    $candidateUrls = $whatsappService->buildWebhookCandidateUrls($cfg['statusCallbackUrl'] ?? null);
    if ($secrets['authToken'] === '' || !$whatsappService->verifyTwilioSignature($secrets['authToken'], $sig, $candidateUrls, $formParams)) {
        gesimmoJson(403, ['message' => 'Signature Twilio invalide ou absente.']);
    }
    $whatsappService->handleStatusWebhook($formParams);
    if (ob_get_level() > 0) ob_clean();
    http_response_code(204);
    exit;
}

if ($route === 'webhooks/twilio/inbound' && $method === 'POST') {
    $licenseClient->requireModule('whatsappCampaigns');
    $formParams = $_POST;
    if (empty($formParams) && $rawInput) {
        parse_str($rawInput, $formParams);
    }
    $secrets = $whatsappService->getSecrets();
    $sig = (string)($_SERVER['HTTP_X_TWILIO_SIGNATURE'] ?? '');
    $cfg = $whatsappService->getPublicConfig();
    $candidateUrls = $whatsappService->buildWebhookCandidateUrls($cfg['inboundCallbackUrl'] ?? null);
    if ($secrets['authToken'] === '' || !$whatsappService->verifyTwilioSignature($secrets['authToken'], $sig, $candidateUrls, $formParams)) {
        gesimmoJson(403, ['message' => 'Signature Twilio invalide ou absente.']);
    }
    $whatsappService->handleInboundWebhook($formParams);
    if (ob_get_level() > 0) ob_clean();
    http_response_code(200);
    header('Content-Type: text/xml; charset=UTF-8');
    echo '<?xml version="1.0" encoding="UTF-8"?><Response></Response>';
    exit;
}

// Toutes les autres routes nécessitent une session valide + CSRF sur les mutations
$session = $auth->requireAuth();
if (in_array($method, ['POST', 'PUT', 'DELETE', 'PATCH'], true)) {
    $auth->requireCsrf($session);
}

// Verrouillage obligatoire tant que le mot de passe initial/temporaire n'a pas été renouvelé
if ($route !== 'auth/changePassword') {
    $auth->requirePasswordChanged($session);
}

// Vérification globale de la licence centrale (sauf routes de statut/synchro/transfert/sauvegarde admin/changement mdp)
$licenseBypassRoutes = ['auth/changePassword', 'license/status', 'license/sync', 'license/transfer', 'exportAgencyBackup'];
if (!in_array($route, $licenseBypassRoutes, true)) {
    $licenseClient->requireActiveInstallation();
}

$requireOpenSessionOrAdmin = function (?string $sessId) use ($pdo, $session): void {
    if (!$sessId || ($session['userRole'] ?? '') === 'admin') {
        return;
    }
    $sSt = $pdo->prepare("SELECT status FROM sessions WHERE id = ? LIMIT 1");
    $sSt->execute([$sessId]);
    $row = $sSt->fetch(PDO::FETCH_ASSOC);
    if ($row && ($row['status'] ?? '') === 'closed') {
        gesimmoJson(403, ['code' => 'SESSION_CLOSED_LOCKED', 'message' => 'Accès refusé : cette session est clôturée et verrouillée en modification pour les agents.']);
    }
};

if (ob_get_level() > 0) {
    ob_clean();
}

switch ($route) {
    case 'license/status':
        if ($method === 'GET') {
            $forceSync = !empty($_GET['sync']);
            gesimmoJson(200, ['licenseStatus' => $licenseClient->getStatus($forceSync, 'verify')]);
        }
        break;

    case 'license/sync':
        if ($method === 'POST') {
            $st = $licenseClient->syncWithCentral(true, 'heartbeat');
            gesimmoJson(200, [
                'synced' => empty($st['lastSyncError']),
                'licenseStatus' => $st,
            ]);
        }
        break;

    case 'license/transfer':
        if ($method === 'POST') {
            $auth->requireAdmin($session);
            try {
                $st = $licenseClient->transferWithToken((string)($input['transferToken'] ?? ''));
                gesimmoJson(200, [
                    'ok' => true,
                    'message' => 'Installation transférée et réactivée avec succès.',
                    'licenseStatus' => $st,
                ]);
            } catch (\Throwable $e) {
                gesimmoJson(400, ['ok' => false, 'message' => $e->getMessage()]);
            }
        }
        break;

    case 'auth/changePassword':
        if ($method === 'POST') {
            $auth->changePassword($session, $input);
            echo json_encode(['success' => true]);
        }
        break;

    case 'exportAgencyBackup':
        if ($method === 'GET') {
            $auth->requireAdmin($session);
            $agencyRow = formatAgencyRow($pdo->query("SELECT * FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: null, false);
            $usersRows = array_map(function ($u) use ($auth) { return $auth->sanitizeUser($u); }, $pdo->query("SELECT * FROM users")->fetchAll(PDO::FETCH_ASSOC));
            echo json_encode([
                'exportedAt' => date('c'),
                'version' => '1.0.0',
                'agency' => $agencyRow,
                'users' => $usersRows,
                'owners' => $pdo->query("SELECT * FROM owners")->fetchAll(PDO::FETCH_ASSOC),
                'properties' => $pdo->query("SELECT * FROM properties")->fetchAll(PDO::FETCH_ASSOC),
                'tenants' => $pdo->query("SELECT * FROM tenants")->fetchAll(PDO::FETCH_ASSOC),
                'sessions' => $pdo->query("SELECT * FROM sessions")->fetchAll(PDO::FETCH_ASSOC),
                'payments' => $pdo->query("SELECT * FROM payments")->fetchAll(PDO::FETCH_ASSOC),
                'expenses' => $pdo->query("SELECT * FROM expenses")->fetchAll(PDO::FETCH_ASSOC),
                'agencyExpenses' => $pdo->query("SELECT * FROM agencyExpenses")->fetchAll(PDO::FETCH_ASSOC),
                'depositRefunds' => $pdo->query("SELECT * FROM depositRefunds")->fetchAll(PDO::FETCH_ASSOC),
                'ownerPayments' => $pdo->query("SELECT * FROM ownerPayments")->fetchAll(PDO::FETCH_ASSOC),
                'preFinancings' => $pdo->query("SELECT * FROM preFinancings")->fetchAll(PDO::FETCH_ASSOC),
                'documentTemplates' => $pdo->query("SELECT * FROM documentTemplates")->fetchAll(PDO::FETCH_ASSOC),
                'meterReadings' => $pdo->query("SELECT * FROM meterReadings")->fetchAll(PDO::FETCH_ASSOC),
                'meterTariffs' => $pdo->query("SELECT * FROM meterTariffs")->fetchAll(PDO::FETCH_ASSOC),
                'meterAuditLogs' => $pdo->query("SELECT * FROM meterAuditLogs")->fetchAll(PDO::FETCH_ASSOC),
            ]);
        }
        break;

    case 'agency':
        if ($method === 'GET') {
            $row = $pdo->query("SELECT * FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: null;
            echo json_encode(formatAgencyRow($row, ($session['userRole'] ?? '') === 'admin'));
        } elseif ($method === 'POST') {
            $auth->requireAdmin($session);
            $existingRow = $pdo->query("SELECT * FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: null;
            $recoveryColsJson = isset($input['recoveryColumns']) ? json_encode($input['recoveryColumns']) : null;
            $commRate = isset($input['commissionRate']) ? (float)$input['commissionRate'] : 10.0;
            $elecEnabled = !empty($input['electricityMeterEnabled']) ? 1 : 0;
            $waterEnabled = !empty($input['waterMeterEnabled']) ? 1 : 0;

            $signatureToSave = $existingRow ? (string)($existingRow['signatureImage'] ?? '') : '';
            $stampToSave = $existingRow ? (string)($existingRow['stampImage'] ?? '') : '';
            try {
                if (array_key_exists('signatureImage', $input)) {
                    $signatureToSave = !empty($input['signatureImage'])
                        ? $visualIdentityService->validateAndNormalizeVisualImage($input['signatureImage'])['dataUrl']
                        : '';
                }
                if (array_key_exists('stampImage', $input)) {
                    $stampToSave = !empty($input['stampImage'])
                        ? $visualIdentityService->validateAndNormalizeVisualImage($input['stampImage'])['dataUrl']
                        : '';
                }
            } catch (InvalidArgumentException $e) {
                gesimmoJson(400, ['message' => $e->getMessage()]);
            }

            if (!$existingRow) {
                $s = $pdo->prepare("INSERT INTO agency (id, name, logo, address, country, city, currency, phonePrefix, phone, email, website, tradeRegister, ifu, reminderEnabled, reminderDaysBefore, reminderCount, twilioAccountSid, twilioAuthToken, twilioPhoneNumber, depositMandatory, pitFeeLabel, commissionRate, showReversementsHistory, showExpensesTotalInRecovery, showCommissionsTotalInRecovery, showTenantPayments, showAgencyAdvances, showExpectedRentTotal, showCollectedRentTotal, showDirectTenantCollections, showChargesTotal, showDepositsTotal, showRentPaidByDeposit, showCautionDeductions, showEmptyRoomsInRecovery, showDeletedTenantsInRecovery, showRoomCountsInRecovery, ownerFolderFeeMandatory, electricityMeterEnabled, waterMeterEnabled, recoveryColumns, signatureImage, stampImage) VALUES (1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
                $s->execute([
                    $input['name'] ?? '',
                    $input['logo'] ?? '',
                    $input['address'] ?? '',
                    $input['country'] ?? '',
                    $input['city'] ?? '',
                    trim((string)($input['currency'] ?? '')) ?: 'FCFA',
                    $input['phonePrefix'] ?? '',
                    $input['phone'] ?? '',
                    $input['email'] ?? '',
                    $input['website'] ?? '',
                    $input['tradeRegister'] ?? null,
                    $input['ifu'] ?? null,
                    !empty($input['reminderEnabled']) ? 1 : 0,
                    $input['reminderDaysBefore'] ?? 3,
                    $input['reminderCount'] ?? 1,
                    '',
                    '',
                    $input['twilioPhoneNumber'] ?? '',
                    !empty($input['depositMandatory']) ? 1 : 0,
                    $input['pitFeeLabel'] ?? 'Fosse / Ordures',
                    $commRate,
                    isset($input['showReversementsHistory']) ? ($input['showReversementsHistory'] ? 1 : 0) : 1,
                    isset($input['showExpensesTotalInRecovery']) ? ($input['showExpensesTotalInRecovery'] ? 1 : 0) : 1,
                    isset($input['showCommissionsTotalInRecovery']) ? ($input['showCommissionsTotalInRecovery'] ? 1 : 0) : 1,
                    isset($input['showTenantPayments']) ? ($input['showTenantPayments'] ? 1 : 0) : 1,
                    isset($input['showAgencyAdvances']) ? ($input['showAgencyAdvances'] ? 1 : 0) : 1,
                    isset($input['showExpectedRentTotal']) ? ($input['showExpectedRentTotal'] ? 1 : 0) : 1,
                    isset($input['showCollectedRentTotal']) ? ($input['showCollectedRentTotal'] ? 1 : 0) : 1,
                    isset($input['showDirectTenantCollections']) ? ($input['showDirectTenantCollections'] ? 1 : 0) : 1,
                    isset($input['showChargesTotal']) ? ($input['showChargesTotal'] ? 1 : 0) : 1,
                    isset($input['showDepositsTotal']) ? ($input['showDepositsTotal'] ? 1 : 0) : 1,
                    isset($input['showRentPaidByDeposit']) ? ($input['showRentPaidByDeposit'] ? 1 : 0) : 1,
                    isset($input['showCautionDeductions']) ? ($input['showCautionDeductions'] ? 1 : 0) : 1,
                    !empty($input['showEmptyRoomsInRecovery']) ? 1 : 0,
                    !empty($input['showDeletedTenantsInRecovery']) ? 1 : 0,
                    isset($input['showRoomCountsInRecovery']) ? ($input['showRoomCountsInRecovery'] ? 1 : 0) : 1,
                    isset($input['ownerFolderFeeMandatory']) ? ($input['ownerFolderFeeMandatory'] ? 1 : 0) : 1,
                    $elecEnabled,
                    $waterEnabled,
                    $recoveryColsJson,
                    $signatureToSave,
                    $stampToSave
                ]);
            } else {
                $existingId = $existingRow['id'] ?? 1;
                $s = $pdo->prepare("UPDATE agency SET name=?, logo=?, address=?, country=?, city=?, currency=?, phonePrefix=?, phone=?, email=?, website=?, tradeRegister=?, ifu=?, reminderEnabled=?, reminderDaysBefore=?, reminderCount=?, twilioAccountSid=?, twilioAuthToken=?, twilioPhoneNumber=?, depositMandatory=?, pitFeeLabel=?, commissionRate=?, showReversementsHistory=?, showExpensesTotalInRecovery=?, showCommissionsTotalInRecovery=?, showTenantPayments=?, showAgencyAdvances=?, showExpectedRentTotal=?, showCollectedRentTotal=?, showDirectTenantCollections=?, showChargesTotal=?, showDepositsTotal=?, showRentPaidByDeposit=?, showCautionDeductions=?, showEmptyRoomsInRecovery=?, showDeletedTenantsInRecovery=?, showRoomCountsInRecovery=?, ownerFolderFeeMandatory=?, electricityMeterEnabled=?, waterMeterEnabled=?, recoveryColumns=?, signatureImage=?, stampImage=? WHERE id=?");
                $s->execute([
                    $input['name'] ?? '',
                    $input['logo'] ?? '',
                    $input['address'] ?? '',
                    $input['country'] ?? '',
                    $input['city'] ?? '',
                    trim((string)($input['currency'] ?? '')) ?: 'FCFA',
                    $input['phonePrefix'] ?? '',
                    $input['phone'] ?? '',
                    $input['email'] ?? '',
                    $input['website'] ?? '',
                    $input['tradeRegister'] ?? null,
                    $input['ifu'] ?? null,
                    !empty($input['reminderEnabled']) ? 1 : 0,
                    $input['reminderDaysBefore'] ?? 3,
                    $input['reminderCount'] ?? 1,
                    '',
                    '',
                    $input['twilioPhoneNumber'] ?? '',
                    !empty($input['depositMandatory']) ? 1 : 0,
                    $input['pitFeeLabel'] ?? 'Fosse / Ordures',
                    $commRate,
                    isset($input['showReversementsHistory']) ? ($input['showReversementsHistory'] ? 1 : 0) : 1,
                    isset($input['showExpensesTotalInRecovery']) ? ($input['showExpensesTotalInRecovery'] ? 1 : 0) : 1,
                    isset($input['showCommissionsTotalInRecovery']) ? ($input['showCommissionsTotalInRecovery'] ? 1 : 0) : 1,
                    isset($input['showTenantPayments']) ? ($input['showTenantPayments'] ? 1 : 0) : 1,
                    isset($input['showAgencyAdvances']) ? ($input['showAgencyAdvances'] ? 1 : 0) : 1,
                    isset($input['showExpectedRentTotal']) ? ($input['showExpectedRentTotal'] ? 1 : 0) : 1,
                    isset($input['showCollectedRentTotal']) ? ($input['showCollectedRentTotal'] ? 1 : 0) : 1,
                    isset($input['showDirectTenantCollections']) ? ($input['showDirectTenantCollections'] ? 1 : 0) : 1,
                    isset($input['showChargesTotal']) ? ($input['showChargesTotal'] ? 1 : 0) : 1,
                    isset($input['showDepositsTotal']) ? ($input['showDepositsTotal'] ? 1 : 0) : 1,
                    isset($input['showRentPaidByDeposit']) ? ($input['showRentPaidByDeposit'] ? 1 : 0) : 1,
                    isset($input['showCautionDeductions']) ? ($input['showCautionDeductions'] ? 1 : 0) : 1,
                    !empty($input['showEmptyRoomsInRecovery']) ? 1 : 0,
                    !empty($input['showDeletedTenantsInRecovery']) ? 1 : 0,
                    isset($input['showRoomCountsInRecovery']) ? ($input['showRoomCountsInRecovery'] ? 1 : 0) : 1,
                    isset($input['ownerFolderFeeMandatory']) ? ($input['ownerFolderFeeMandatory'] ? 1 : 0) : 1,
                    $elecEnabled,
                    $waterEnabled,
                    $recoveryColsJson,
                    $signatureToSave,
                    $stampToSave,
                    $existingId
                ]);
            }
            echo json_encode(["success" => true]);
        }
        break;

    case 'agency/visual-identity':
        if ($method === 'GET') {
            $row = $pdo->query("SELECT signatureImage, stampImage FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
            $sig = (string)($row['signatureImage'] ?? '');
            $stamp = (string)($row['stampImage'] ?? '');
            gesimmoJson(200, [
                'signatureImage' => $sig,
                'stampImage' => $stamp,
                'hasSignature' => $sig !== '',
                'hasStamp' => $stamp !== '',
                'maxFileSizeBytes' => $visualIdentityService->getMaxAssetBytes(),
                'allowedFormats' => ['image/png', 'image/jpeg'],
            ]);
        }
        break;

    case 'agency/signature':
        $auth->requireAdmin($session);
        if ($method === 'POST') {
            try {
                $validated = $visualIdentityService->validateAndNormalizeVisualImage($input['image'] ?? null);
                $existingId = $pdo->query("SELECT id FROM agency ORDER BY id DESC LIMIT 1")->fetchColumn();
                if ($existingId) {
                    $pdo->prepare("UPDATE agency SET signatureImage = ? WHERE id = ?")->execute([$validated['dataUrl'], $existingId]);
                } else {
                    $pdo->prepare("INSERT INTO agency (id, name, signatureImage) VALUES (1, 'GESIMMO Pro', ?)")->execute([$validated['dataUrl']]);
                }
                gesimmoJson(200, [
                    'success' => true,
                    'signatureImage' => $validated['dataUrl'],
                    'hasSignature' => true,
                    'width' => $validated['width'],
                    'height' => $validated['height'],
                    'byteSize' => $validated['byteSize'],
                ]);
            } catch (InvalidArgumentException $e) {
                gesimmoJson(400, ['message' => $e->getMessage()]);
            }
        } elseif ($method === 'DELETE') {
            $existingId = $pdo->query("SELECT id FROM agency ORDER BY id DESC LIMIT 1")->fetchColumn();
            if ($existingId) {
                $pdo->prepare("UPDATE agency SET signatureImage = '' WHERE id = ?")->execute([$existingId]);
            }
            gesimmoJson(200, ['success' => true, 'signatureImage' => '', 'hasSignature' => false]);
        }
        break;

    case 'agency/stamp':
        $auth->requireAdmin($session);
        if ($method === 'POST') {
            try {
                $validated = $visualIdentityService->validateAndNormalizeVisualImage($input['image'] ?? null);
                $existingId = $pdo->query("SELECT id FROM agency ORDER BY id DESC LIMIT 1")->fetchColumn();
                if ($existingId) {
                    $pdo->prepare("UPDATE agency SET stampImage = ? WHERE id = ?")->execute([$validated['dataUrl'], $existingId]);
                } else {
                    $pdo->prepare("INSERT INTO agency (id, name, stampImage) VALUES (1, 'GESIMMO Pro', ?)")->execute([$validated['dataUrl']]);
                }
                gesimmoJson(200, [
                    'success' => true,
                    'stampImage' => $validated['dataUrl'],
                    'hasStamp' => true,
                    'width' => $validated['width'],
                    'height' => $validated['height'],
                    'byteSize' => $validated['byteSize'],
                ]);
            } catch (InvalidArgumentException $e) {
                gesimmoJson(400, ['message' => $e->getMessage()]);
            }
        } elseif ($method === 'DELETE') {
            $existingId = $pdo->query("SELECT id FROM agency ORDER BY id DESC LIMIT 1")->fetchColumn();
            if ($existingId) {
                $pdo->prepare("UPDATE agency SET stampImage = '' WHERE id = ?")->execute([$existingId]);
            }
            gesimmoJson(200, ['success' => true, 'stampImage' => '', 'hasStamp' => false]);
        }
        break;

    case 'owners':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['owners', 'properties', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $auth->requireAnyView($session, ['dashboard', 'owners', 'properties', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $rows = $pdo->query("SELECT * FROM owners ORDER BY createdAt DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['folderFeesPaid'] = isset($r['folderFeesPaid']) ? (float)$r['folderFeesPaid'] : 0;
            }
            echo json_encode($rows);
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('owners');
            $auth->requireAnyView($session, ['owners']);
            $s = $pdo->prepare("REPLACE INTO owners (id, type, firstName, lastName, email, phone, address, identityNumber, notes, folderFeesPaid, createdAt) VALUES (?,?,?,?,?,?,?,?,?,?,?)");
            $s->execute([
                $input['id'],
                $input['type'] ?? 'Particulier',
                $input['firstName'],
                $input['lastName'],
                $input['email'],
                $input['phone'],
                $input['address'],
                $input['identityNumber'] ?? null,
                $input['notes'] ?? null,
                isset($input['folderFeesPaid']) ? (float)$input['folderFeesPaid'] : 0,
                $input['createdAt']
            ]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('owners');
            $auth->requireAnyView($session, ['owners']);
            $pdo->prepare("DELETE FROM owners WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'properties':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['properties', 'owners', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $auth->requireAnyView($session, ['dashboard', 'owners', 'properties', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $props = $pdo->query("SELECT * FROM properties")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($props as &$p) {
                $p['totalRooms'] = isset($p['totalRooms']) ? (int)$p['totalRooms'] : 0;
                $p['price'] = isset($p['price']) ? (float)$p['price'] : 0;
                $p['commissionRate'] = isset($p['commissionRate']) ? (float)$p['commissionRate'] : 10;
            }
            echo json_encode($props);
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('properties');
            $auth->requireAnyView($session, ['properties']);
            $s = $pdo->prepare("REPLACE INTO properties (id, ownerId, name, type, address, price, description, status, commissionRate, totalRooms) VALUES (?,?,?,?,?,?,?,?,?,?)");
            $s->execute([$input['id'], $input['ownerId'], $input['name'], $input['type'], $input['address'], $input['price'] ?? 0, $input['description'], $input['status'] ?? 'Libre', $input['commissionRate'], isset($input['totalRooms']) ? (int)$input['totalRooms'] : 0]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('properties');
            $auth->requireAnyView($session, ['properties']);
            $pdo->prepare("DELETE FROM properties WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'tenants':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['tenants', 'properties', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $auth->requireAnyView($session, ['dashboard', 'properties', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'documents', 'operationJournal', 'whatsappCampaigns']);
            $data = $pdo->query("SELECT * FROM tenants")->fetchAll(PDO::FETCH_ASSOC);
            foreach($data as &$t) {
                $t['deletedFromRecovery'] = !empty($t['deletedFromRecovery']);
                $t['rentAmount'] = isset($t['rentAmount']) ? (float)$t['rentAmount'] : 0;
                $t['initialDeposit'] = isset($t['initialDeposit']) ? (float)$t['initialDeposit'] : 0;
                $t['remainingDeposit'] = isset($t['remainingDeposit']) ? (float)$t['remainingDeposit'] : 0;
                $t['agencyCommission'] = isset($t['agencyCommission']) ? (float)$t['agencyCommission'] : 0;
                $t['deductionsByAgency'] = isset($t['deductionsByAgency']) ? (float)$t['deductionsByAgency'] : 0;
                $t['deductionsByOwner'] = isset($t['deductionsByOwner']) ? (float)$t['deductionsByOwner'] : 0;
                $t['refundAmount'] = isset($t['refundAmount']) ? (float)$t['refundAmount'] : 0;
                $t['electricityMeterInitialized'] = !empty($t['electricityMeterInitialized']);
                $t['electricityInitialIndex'] = $t['electricityInitialIndex'] !== null ? (float)$t['electricityInitialIndex'] : null;
                $t['electricityLastIndex'] = $t['electricityLastIndex'] !== null ? (float)$t['electricityLastIndex'] : null;
                $t['electricityUnitPrice'] = $t['electricityUnitPrice'] !== null ? (float)$t['electricityUnitPrice'] : null;
                $t['waterMeterInitialized'] = !empty($t['waterMeterInitialized']);
                $t['waterInitialIndex'] = $t['waterInitialIndex'] !== null ? (float)$t['waterInitialIndex'] : null;
                $t['waterLastIndex'] = $t['waterLastIndex'] !== null ? (float)$t['waterLastIndex'] : null;
                $t['waterUnitPrice'] = $t['waterUnitPrice'] !== null ? (float)$t['waterUnitPrice'] : null;
                $t['whatsappPhone'] = (string)($t['whatsappPhone'] ?? '');
                $t['whatsappOptIn'] = !isset($t['whatsappOptIn']) || !empty($t['whatsappOptIn']);
                $t['whatsappOptOutReason'] = (string)($t['whatsappOptOutReason'] ?? '');
                if (!empty($t['preservedInSessionIds'])) {
                    $decoded = json_decode($t['preservedInSessionIds'], true);
                    $t['preservedInSessionIds'] = is_array($decoded) ? $decoded : [];
                } else {
                    $t['preservedInSessionIds'] = [];
                }
            }
            echo json_encode($data);
        } elseif ($method === 'POST') {
            $licenseClient->requireAnyModule(['tenants', 'recovery', 'operationJournal']);
            $auth->requireAnyView($session, ['tenants', 'recovery', 'operationJournal']);
            $tenantId = $input['id'] ?? gesimmoUuid();
            $existingStmt = $pdo->prepare("SELECT * FROM tenants WHERE id = ?");
            $existingStmt->execute([$tenantId]);
            $existingRow = $existingStmt->fetch(PDO::FETCH_ASSOC) ?: null;

            $preservedJson = isset($input['preservedInSessionIds']) ? json_encode($input['preservedInSessionIds']) : '[]';
            $isDel = !empty($input['deletedFromRecovery']) ? 1 : 0;

            $elecInit = array_key_exists('electricityMeterInitialized', $input) ? (!empty($input['electricityMeterInitialized']) ? 1 : 0) : ($existingRow ? (int)$existingRow['electricityMeterInitialized'] : 0);
            $elecInitIdx = array_key_exists('electricityInitialIndex', $input) ? $input['electricityInitialIndex'] : ($existingRow['electricityInitialIndex'] ?? null);
            $elecLastIdx = $existingRow && $existingRow['electricityLastIndex'] !== null ? $existingRow['electricityLastIndex'] : ($input['electricityLastIndex'] ?? $elecInitIdx);
            $elecPrice = array_key_exists('electricityUnitPrice', $input) ? $input['electricityUnitPrice'] : ($existingRow['electricityUnitPrice'] ?? null);

            $waterInit = array_key_exists('waterMeterInitialized', $input) ? (!empty($input['waterMeterInitialized']) ? 1 : 0) : ($existingRow ? (int)$existingRow['waterMeterInitialized'] : 0);
            $waterInitIdx = array_key_exists('waterInitialIndex', $input) ? $input['waterInitialIndex'] : ($existingRow['waterInitialIndex'] ?? null);
            $waterLastIdx = $existingRow && $existingRow['waterLastIndex'] !== null ? $existingRow['waterLastIndex'] : ($input['waterLastIndex'] ?? $waterInitIdx);
            $waterPrice = array_key_exists('waterUnitPrice', $input) ? $input['waterUnitPrice'] : ($existingRow['waterUnitPrice'] ?? null);

            $waPhone = trim((string)($input['whatsappPhone'] ?? ($existingRow['whatsappPhone'] ?? '')));
            $waOptIn = array_key_exists('whatsappOptIn', $input) ? (!empty($input['whatsappOptIn']) ? 1 : 0) : ($existingRow ? (int)($existingRow['whatsappOptIn'] ?? 1) : 1);
            $waOptReason = trim((string)($input['whatsappOptOutReason'] ?? ($existingRow['whatsappOptOutReason'] ?? '')));
            $waConsentAt = ($existingRow && ((int)($existingRow['whatsappOptIn'] ?? 1) === $waOptIn))
                ? ($existingRow['whatsappConsentUpdatedAt'] ?? date('Y-m-d H:i:s'))
                : date('Y-m-d H:i:s');

            $s = $pdo->prepare("REPLACE INTO tenants (id, propertyId, firstName, lastName, email, phone, startDate, endDate, status, rentAmount, initialDeposit, remainingDeposit, lastPaidMonth, roomNumber, roomLocation, depositSessionId, deletedFromRecovery, preservedInSessionIds, agencyCommission, depositHolder, deductionsByAgency, deductionsByOwner, refundAmount, refundDate, refundStatus, roomStatus, electricityMeterInitialized, electricityInitialIndex, electricityLastIndex, electricityUnitPrice, waterMeterInitialized, waterInitialIndex, waterLastIndex, waterUnitPrice, whatsappPhone, whatsappOptIn, whatsappOptOutReason, whatsappConsentUpdatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
            $s->execute([
                $tenantId,
                $input['propertyId'] ?? '',
                $input['firstName'] ?? '',
                $input['lastName'] ?? '',
                $input['email'] ?? '',
                $input['phone'] ?? '',
                $input['startDate'] ?? date('Y-m-d'),
                $input['endDate'] ?? null,
                $input['status'] ?? 'Actif',
                $input['rentAmount'] ?? 0,
                $input['initialDeposit'] ?? 0,
                $input['remainingDeposit'] ?? 0,
                $input['lastPaidMonth'] ?? null,
                $input['roomNumber'] ?? null,
                $input['roomLocation'] ?? null,
                $input['depositSessionId'] ?? null,
                $isDel,
                $preservedJson,
                $input['agencyCommission'] ?? 0,
                $input['depositHolder'] ?? 'agence',
                $input['deductionsByAgency'] ?? 0,
                $input['deductionsByOwner'] ?? 0,
                $input['refundAmount'] ?? 0,
                $input['refundDate'] ?? null,
                $input['refundStatus'] ?? 'non_restitué',
                $input['roomStatus'] ?? 'Occupée',
                $elecInit,
                $elecInitIdx,
                $elecLastIdx,
                $elecPrice,
                $waterInit,
                $waterInitIdx,
                $waterLastIdx,
                $waterPrice,
                $waPhone,
                $waOptIn,
                $waOptReason ?: null,
                $waConsentAt
            ]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('tenants');
            $auth->requireAnyView($session, ['tenants']);
            $s = $pdo->prepare("UPDATE tenants SET deletedFromRecovery=1, status='Sorti', preservedInSessionIds='[]' WHERE id=?");
            $s->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'payments':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['recovery', 'encaissements', 'operationJournal', 'ownerPayments', 'preFinancing', 'reports', 'agencyAccounting', 'tenants', 'whatsappCampaigns']);
            $auth->requireAnyView($session, ['dashboard', 'tenants', 'recovery', 'encaissements', 'ownerPayments', 'preFinancing', 'reports', 'agencyAccounting', 'operationJournal', 'viewCommissions', 'viewTotalCommissions', 'viewNetBalance', 'whatsappCampaigns']);
            $data = $pdo->query("SELECT * FROM payments ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach($data as &$r) {
                $r['extras'] = json_decode($r['extras'] ?: '[]');
                $r['monthsPaid'] = isset($r['monthsPaid']) ? (int)$r['monthsPaid'] : 1;
                $r['prorataDays'] = isset($r['prorataDays']) ? (int)$r['prorataDays'] : null;
                $r['rentPaid'] = (float)($r['rentPaid'] ?? 0);
                $r['pitFee'] = (float)($r['pitFee'] ?? 0);
                $r['electricityFee'] = (float)($r['electricityFee'] ?? 0);
                $r['waterFee'] = (float)($r['waterFee'] ?? 0);
                $r['amountPaid'] = (float)($r['amountPaid'] ?? 0);
                $r['isPreFinancingReimbursement'] = !empty($r['isPreFinancingReimbursement']);
                $r['commissionRate'] = $r['commissionRate'] !== null ? (float)$r['commissionRate'] : null;
                $r['commissionAmount'] = $r['commissionAmount'] !== null ? (float)$r['commissionAmount'] : null;
            }
            echo json_encode($data);
        } elseif ($method === 'POST') {
            $licenseClient->requireAnyModule(['recovery', 'operationJournal']);
            $auth->requireAnyView($session, ['recovery', 'operationJournal']);
            $requireOpenSessionOrAdmin($input['sessionId'] ?? null);
            $rawDate = $input['date'] ?? date('Y-m-d H:i:s');
            $formattedDate = date('Y-m-d H:i:s', strtotime($rawDate));
            $extrasVal = isset($input['extras']) ? (is_array($input['extras']) ? json_encode($input['extras']) : $input['extras']) : '[]';

            $commRate = isset($input['commissionRate']) && $input['commissionRate'] !== null ? (float)$input['commissionRate'] : null;
            $commAmount = isset($input['commissionAmount']) && $input['commissionAmount'] !== null ? (float)$input['commissionAmount'] : null;
            if ($commRate === null && !empty($input['tenantId'])) {
                $cSt = $pdo->prepare("SELECT pr.commissionRate FROM tenants t LEFT JOIN properties pr ON pr.id = t.propertyId WHERE t.id = ? LIMIT 1");
                $cSt->execute([$input['tenantId']]);
                $cRow = $cSt->fetch(PDO::FETCH_ASSOC);
                if ($cRow && $cRow['commissionRate'] !== null) {
                    $commRate = (float)$cRow['commissionRate'];
                } else {
                    $agRate = $pdo->query("SELECT commissionRate FROM agency ORDER BY id DESC LIMIT 1")->fetchColumn();
                    $commRate = $agRate !== false ? (float)$agRate : 10.0;
                }
            }
            if ($commAmount === null && $commRate !== null) {
                $rentVal = (float)($input['rentPaid'] ?? 0);
                $isCaution = stripos((string)($input['period'] ?? ''), 'caution') !== false;
                $commAmount = ($rentVal > 0 && !$isCaution) ? (float)round(($rentVal * $commRate) / 100) : 0.0;
            }

            $s = $pdo->prepare("REPLACE INTO payments (id, tenantId, period, rentPaid, pitFee, electricityFee, waterFee, amountPaid, date, status, method, sessionId, extras, previousLastPaidMonth, monthsPaid, prorataDays, collectorId, collectorName, transactionRef, notes, updatedAt, isPreFinancingReimbursement, electricityReadingId, waterReadingId, electricityFeeSource, waterFeeSource, commissionRate, commissionAmount) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
            $s->execute([
                $input['id'],
                $input['tenantId'],
                $input['period'],
                $input['rentPaid'],
                $input['pitFee'],
                $input['electricityFee'],
                $input['waterFee'],
                $input['amountPaid'],
                $formattedDate,
                $input['status'],
                $input['method'],
                $input['sessionId'],
                $extrasVal,
                $input['previousLastPaidMonth'] ?? null,
                $input['monthsPaid'] ?? 1,
                $input['prorataDays'] ?? null,
                $input['collectorId'] ?? null,
                $input['collectorName'] ?? null,
                $input['transactionRef'] ?? null,
                $input['notes'] ?? null,
                !empty($input['updatedAt']) ? date('Y-m-d H:i:s', strtotime($input['updatedAt'])) : null,
                !empty($input['isPreFinancingReimbursement']) ? 1 : 0,
                $input['electricityReadingId'] ?? null,
                $input['waterReadingId'] ?? null,
                $input['electricityFeeSource'] ?? 'manual',
                $input['waterFeeSource'] ?? 'manual',
                $commRate,
                $commAmount
            ]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireAnyModule(['recovery', 'operationJournal']);
            $auth->requireAnyView($session, ['recovery', 'operationJournal']);
            $pEx = $pdo->prepare("SELECT sessionId FROM payments WHERE id = ? LIMIT 1");
            $pEx->execute([$id]);
            $pRow = $pEx->fetch(PDO::FETCH_ASSOC);
            if ($pRow) {
                $requireOpenSessionOrAdmin($pRow['sessionId'] ?? null);
            }
            $pdo->prepare("DELETE FROM payments WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'sessions':
        if ($method === 'GET') {
            if ($auth->canAccessClosedSessions($session)) {
                echo json_encode($pdo->query("SELECT * FROM sessions ORDER BY targetPeriod DESC")->fetchAll(PDO::FETCH_ASSOC));
            } else {
                echo json_encode($pdo->query("SELECT * FROM sessions WHERE status != 'closed' ORDER BY targetPeriod DESC")->fetchAll(PDO::FETCH_ASSOC));
            }
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('recovery');
            $auth->requireAnyView($session, ['recovery']);
            $sessId = $input['id'] ?? gesimmoUuid();
            $exStmt = $pdo->prepare("SELECT status FROM sessions WHERE id = ?");
            $exStmt->execute([$sessId]);
            $existing = $exStmt->fetch(PDO::FETCH_ASSOC);
            if ($existing && ($existing['status'] ?? '') === 'closed' && ($input['status'] ?? '') !== 'closed') {
                $auth->requireAdmin($session);
            }
            $s = $pdo->prepare("REPLACE INTO sessions (id, name, targetPeriod, startDate, endDate, status) VALUES (?,?,?,?,?,?)");
            $s->execute([$sessId, $input['name'], $input['targetPeriod'], $input['startDate'], $input['endDate'] ?? null, $input['status']]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'expenses':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['expenses', 'properties', 'tenants', 'recovery', 'ownerPayments', 'reports', 'operationJournal']);
            $auth->requireAnyView($session, ['dashboard', 'properties', 'tenants', 'recovery', 'ownerPayments', 'reports', 'operationJournal', 'viewTotalExpenses']);
            $rows = $pdo->query("SELECT * FROM expenses ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) {
                $r['amount'] = isset($r['amount']) ? (float)$r['amount'] : 0;
                $r['propertyId'] = $r['propertyId'] ?? '';
                $r['tenantId'] = $r['tenantId'] ?? '';
                $r['sessionId'] = $r['sessionId'] ?? '';
                if (empty($r['expenseScope'])) {
                    $r['expenseScope'] = (!empty($r['tenantId']) || !empty($r['roomId']) || !empty($r['roomNumber'])) ? 'room' : 'property';
                }
            }
            echo json_encode($rows);
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('expenses');
            $auth->requireAnyView($session, ['properties', 'tenants', 'recovery']);
            $requireOpenSessionOrAdmin(trim((string)($input['sessionId'] ?? '')) ?: null);
            $expId = trim((string)($input['id'] ?? ''));
            $description = trim((string)($input['description'] ?? ''));
            $amount = isset($input['amount']) ? (float)$input['amount'] : -1;
            $propertyId = trim((string)($input['propertyId'] ?? ''));
            $tenantId = trim((string)($input['tenantId'] ?? ''));
            $roomId = trim((string)($input['roomId'] ?? ''));
            $roomNumber = trim((string)($input['roomNumber'] ?? ''));
            $roomLabel = trim((string)($input['roomLabel'] ?? ''));
            $scope = trim((string)($input['expenseScope'] ?? ''));
            if ($scope !== 'property' && $scope !== 'room') {
                $scope = ($tenantId !== '' || $roomId !== '' || $roomNumber !== '') ? 'room' : 'property';
            }

            if ($propertyId === '' && $tenantId !== '') {
                $tStmt = $pdo->prepare("SELECT propertyId, roomNumber FROM tenants WHERE id = ?");
                $tStmt->execute([$tenantId]);
                $tRow = $tStmt->fetch(PDO::FETCH_ASSOC);
                if ($tRow) {
                    $propertyId = (string)($tRow['propertyId'] ?? '');
                    if ($roomNumber === '' && !empty($tRow['roomNumber'])) {
                        $roomNumber = (string)$tRow['roomNumber'];
                    }
                }
            }

            if ($expId === '' || $propertyId === '' || $description === '' || !is_numeric($amount) || $amount < 0) {
                http_response_code(400);
                echo json_encode(["message" => "Données de dépense invalides : bien, description et montant >= 0 requis."]);
                break;
            }

            if ($scope === 'room') {
                if ($roomNumber === '' && $roomId === '' && $tenantId === '') {
                    http_response_code(400);
                    echo json_encode(["message" => "Veuillez sélectionner ou identifier la chambre concernée."]);
                    break;
                }
                if ($roomId === '' && $roomNumber !== '') {
                    $roomLower = function_exists('mb_strtolower') ? mb_strtolower($roomNumber, 'UTF-8') : strtolower($roomNumber);
                    $roomId = 'room:' . $propertyId . ':' . $roomLower;
                } elseif ($roomId === '' && $tenantId !== '') {
                    $roomId = 'tenant:' . $tenantId;
                }
            } else {
                $tenantId = '';
                $roomId = null;
                $roomNumber = null;
                $roomLabel = null;
            }

            $s = $pdo->prepare("REPLACE INTO expenses (id, propertyId, tenantId, roomId, roomNumber, roomLabel, expenseScope, sessionId, description, amount, date, createdBy, createdByName) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)");
            $s->execute([
                $expId,
                $propertyId,
                $tenantId,
                $roomId !== '' ? $roomId : null,
                $roomNumber !== '' ? $roomNumber : null,
                $roomLabel !== '' ? $roomLabel : null,
                $scope,
                trim((string)($input['sessionId'] ?? '')),
                $description,
                $amount,
                $input['date'] ?? date('Y-m-d H:i:s'),
                $session['userId'],
                $input['createdByName'] ?? $session['fullName']
            ]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('expenses');
            $auth->requireAnyView($session, ['properties', 'tenants', 'recovery']);
            $exSt = $pdo->prepare("SELECT sessionId FROM expenses WHERE id = ? LIMIT 1");
            $exSt->execute([$id]);
            $exRow = $exSt->fetch(PDO::FETCH_ASSOC);
            if ($exRow && !empty($exRow['sessionId'])) {
                $requireOpenSessionOrAdmin($exRow['sessionId']);
            }
            $pdo->prepare("DELETE FROM expenses WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'agencyExpenses':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['agencyAccounting', 'reports']);
            $auth->requireAnyView($session, ['dashboard', 'agencyAccounting', 'reports', 'viewTotalExpenses', 'viewNetBalance', 'viewOperations']);
            $rows = $pdo->query("SELECT * FROM agencyExpenses ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) $r['amount'] = (float)($r['amount'] ?? 0);
            echo json_encode($rows);
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('agencyAccounting');
            $auth->requireAnyView($session, ['agencyAccounting', 'viewOperations']);
            $requireOpenSessionOrAdmin($input['sessionId'] ?? null);
            $s = $pdo->prepare("REPLACE INTO agencyExpenses (id, sessionId, type, amount, date) VALUES (?,?,?,?,?)");
            $s->execute([$input['id'], $input['sessionId'], $input['type'], $input['amount'], $input['date']]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('agencyAccounting');
            $auth->requireAnyView($session, ['agencyAccounting', 'viewOperations']);
            $aeSt = $pdo->prepare("SELECT sessionId FROM agencyExpenses WHERE id = ? LIMIT 1");
            $aeSt->execute([$id]);
            $aeRow = $aeSt->fetch(PDO::FETCH_ASSOC);
            if ($aeRow) {
                $requireOpenSessionOrAdmin($aeRow['sessionId'] ?? null);
            }
            $pdo->prepare("DELETE FROM agencyExpenses WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'depositRefunds':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['tenants', 'recovery', 'ownerPayments', 'reports', 'operationJournal']);
            $auth->requireAnyView($session, ['dashboard', 'tenants', 'recovery', 'ownerPayments', 'reports', 'operationJournal']);
            $rows = $pdo->query("SELECT * FROM depositRefunds ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) $r['amount'] = (float)($r['amount'] ?? 0);
            echo json_encode($rows);
        } elseif ($method === 'POST') {
            $licenseClient->requireAnyModule(['tenants', 'operationJournal']);
            $auth->requireAnyView($session, ['tenants', 'operationJournal']);
            $requireOpenSessionOrAdmin($input['sessionId'] ?? null);
            $s = $pdo->prepare("REPLACE INTO depositRefunds (id, tenantId, sessionId, amount, date, notes) VALUES (?,?,?,?,?,?)");
            $s->execute([$input['id'] ?? gesimmoUuid(), $input['tenantId'], $input['sessionId'], $input['amount'], $input['date'], $input['notes'] ?? null]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireAnyModule(['tenants', 'operationJournal']);
            $auth->requireAnyView($session, ['tenants', 'operationJournal']);
            $drSt = $pdo->prepare("SELECT sessionId FROM depositRefunds WHERE id = ? LIMIT 1");
            $drSt->execute([$id]);
            $drRow = $drSt->fetch(PDO::FETCH_ASSOC);
            if ($drRow) {
                $requireOpenSessionOrAdmin($drRow['sessionId'] ?? null);
            }
            $pdo->prepare("DELETE FROM depositRefunds WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'ownerPayments':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['ownerPayments', 'reports']);
            $auth->requireAnyView($session, ['dashboard', 'ownerPayments', 'reports']);
            $rows = $pdo->query("SELECT * FROM ownerPayments ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach ($rows as &$r) $r['amount'] = (float)($r['amount'] ?? 0);
            echo json_encode($rows);
        } elseif ($method === 'POST') {
            $licenseClient->requireModule('ownerPayments');
            $auth->requireAnyView($session, ['ownerPayments']);
            $requireOpenSessionOrAdmin($input['sessionId'] ?? null);
            $s = $pdo->prepare("REPLACE INTO ownerPayments (id, ownerId, sessionId, amount, date, method, notes) VALUES (?,?,?,?,?,?,?)");
            $s->execute([$input['id'], $input['ownerId'], $input['sessionId'], $input['amount'], $input['date'], $input['method'], $input['notes'] ?? '']);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireModule('ownerPayments');
            $auth->requireAnyView($session, ['ownerPayments']);
            $opSt = $pdo->prepare("SELECT sessionId FROM ownerPayments WHERE id = ? LIMIT 1");
            $opSt->execute([$id]);
            $opRow = $opSt->fetch(PDO::FETCH_ASSOC);
            if ($opRow) {
                $requireOpenSessionOrAdmin($opRow['sessionId'] ?? null);
            }
            $pdo->prepare("DELETE FROM ownerPayments WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'preFinancings':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['preFinancing', 'recovery', 'ownerPayments', 'reports']);
            $auth->requireAnyView($session, ['dashboard', 'recovery', 'ownerPayments', 'preFinancing', 'reports']);
            $data = $pdo->query("SELECT * FROM preFinancings ORDER BY date DESC")->fetchAll(PDO::FETCH_ASSOC);
            foreach($data as &$pf) {
                $pf['amount'] = (float)($pf['amount'] ?? 0);
                $pf['grossAmount'] = $pf['grossAmount'] !== null ? (float)$pf['grossAmount'] : null;
                $pf['commissionRate'] = $pf['commissionRate'] !== null ? (float)$pf['commissionRate'] : null;
                $pf['commissionAmount'] = $pf['commissionAmount'] !== null ? (float)$pf['commissionAmount'] : null;
                $pf['netAmount'] = $pf['netAmount'] !== null ? (float)$pf['netAmount'] : null;
                $pf['previousLastPaidMonth'] = $pf['previousLastPaidMonth'] ?? null;
            }
            echo json_encode($data);
        } elseif ($method === 'POST') {
            $licenseClient->requireAnyModule(['preFinancing', 'recovery', 'ownerPayments']);
            $auth->requireAnyView($session, ['preFinancing', 'recovery', 'ownerPayments']);
            $requireOpenSessionOrAdmin($input['sessionId'] ?? null);
            $pfCommRate = isset($input['commissionRate']) && $input['commissionRate'] !== null ? (float)$input['commissionRate'] : null;
            if ($pfCommRate === null && !empty($input['grossAmount']) && (float)$input['grossAmount'] > 0 && isset($input['commissionAmount'])) {
                $pfCommRate = round(((float)$input['commissionAmount'] * 100) / (float)$input['grossAmount'], 2);
            }
            $s = $pdo->prepare("REPLACE INTO preFinancings (id, ownerId, sessionId, tenantId, propertyId, amount, grossAmount, commissionRate, commissionAmount, netAmount, date, totalTenants, paidCount, unpaidCount, status, regularizedAt, regularizedPaymentId, previousLastPaidMonth, notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
            $s->execute([
                $input['id'],
                $input['ownerId'],
                $input['sessionId'],
                $input['tenantId'] ?? null,
                $input['propertyId'] ?? null,
                $input['amount'],
                $input['grossAmount'] ?? null,
                $pfCommRate,
                $input['commissionAmount'] ?? null,
                $input['netAmount'] ?? null,
                $input['date'],
                $input['totalTenants'] ?? null,
                $input['paidCount'] ?? null,
                $input['unpaidCount'] ?? null,
                $input['status'] ?? 'actif',
                $input['regularizedAt'] ?? null,
                $input['regularizedPaymentId'] ?? null,
                $input['previousLastPaidMonth'] ?? null,
                $input['notes'] ?? ''
            ]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $licenseClient->requireAnyModule(['preFinancing', 'recovery', 'ownerPayments']);
            $auth->requireAnyView($session, ['preFinancing', 'recovery', 'ownerPayments']);
            $pfSt = $pdo->prepare("SELECT sessionId FROM preFinancings WHERE id = ? LIMIT 1");
            $pfSt->execute([$id]);
            $pfRow = $pfSt->fetch(PDO::FETCH_ASSOC);
            if ($pfRow) {
                $requireOpenSessionOrAdmin($pfRow['sessionId'] ?? null);
            }
            $pdo->prepare("DELETE FROM preFinancings WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'documentTemplates':
        $licenseClient->requireModule('documents');
        if ($method === 'GET') {
            $auth->requireAnyView($session, ['documents']);
            echo json_encode($pdo->query("SELECT * FROM documentTemplates ORDER BY name ASC")->fetchAll(PDO::FETCH_ASSOC));
        } elseif ($method === 'POST') {
            $auth->requireAnyView($session, ['documents']);
            $s = $pdo->prepare("REPLACE INTO documentTemplates (id, name, type, content) VALUES (?,?,?,?)");
            $s->execute([$input['id'] ?? gesimmoUuid(), $input['name'], $input['type'], $input['content']]);
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $auth->requireAnyView($session, ['documents']);
            $pdo->prepare("DELETE FROM documentTemplates WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'users':
        if ($method === 'GET') {
            $auth->requireAdmin($session);
            $rows = $pdo->query("SELECT * FROM users WHERE role IN ('admin', 'agent')")->fetchAll(PDO::FETCH_ASSOC);
            echo json_encode(array_map(function ($u) use ($auth) { return $auth->sanitizeUser($u); }, $rows));
        } elseif ($method === 'POST') {
            $auth->requireAdmin($session);
            $userId = trim((string)($input['id'] ?? gesimmoUuid()));
            $username = trim((string)($input['username'] ?? ''));
            $fullName = trim((string)($input['fullName'] ?? ''));
            $email = trim((string)($input['email'] ?? ''));
            $role = ($input['role'] ?? 'agent') === 'admin' ? 'admin' : 'agent';
            $allowedViewsJson = json_encode($input['allowedViews'] ?? []);
            $canAccessClosed = !empty($input['canAccessClosedSessions']) ? 1 : 0;
            $isActive = isset($input['isActive']) ? (!empty($input['isActive']) ? 1 : 0) : 1;

            if ($username === '' || $fullName === '') {
                gesimmoJson(400, ['message' => 'Identifiant et nom complet requis.']);
            }

            $dupStmt = $pdo->prepare("SELECT id FROM users WHERE LOWER(username) = LOWER(?) AND id != ? LIMIT 1");
            $dupStmt->execute([$username, $userId]);
            if ($dupStmt->fetch()) {
                gesimmoJson(409, ['message' => 'Cet identifiant existe déjà.']);
            }

            $exStmt = $pdo->prepare("SELECT id, passwordHash, mustChangePassword, role FROM users WHERE id = ?");
            $exStmt->execute([$userId]);
            $existing = $exStmt->fetch(PDO::FETCH_ASSOC);

            if ($existing && $userId === $session['userId']) {
                $role = $existing['role'];
            }

            $mustChangePwd = $existing ? (!empty($existing['mustChangePassword']) ? 1 : 0) : (!empty($input['mustChangePassword']) ? 1 : 0);
            $plainPassword = (string)($input['password'] ?? '');
            if ($plainPassword !== '') {
                if (strlen($plainPassword) < AuthService::MIN_PASSWORD_LENGTH) {
                    gesimmoJson(400, ['message' => 'Le mot de passe doit contenir au moins ' . AuthService::MIN_PASSWORD_LENGTH . ' caractères.']);
                }
                $hashToStore = $auth->hashPassword($plainPassword);
                if (array_key_exists('mustChangePassword', $input)) {
                    $mustChangePwd = !empty($input['mustChangePassword']) ? 1 : 0;
                }
            } elseif ($existing) {
                $hashToStore = $existing['passwordHash'];
            } else {
                gesimmoJson(400, ['message' => 'Un mot de passe initial d\'au moins ' . AuthService::MIN_PASSWORD_LENGTH . ' caractères est requis.']);
            }

            $nowSql = date('Y-m-d H:i:s');
            if ($existing) {
                $s = $pdo->prepare("UPDATE users SET username=?, email=?, passwordHash=?, fullName=?, role=?, allowedViews=?, canAccessClosedSessions=?, mustChangePassword=?, isActive=?, updatedAt=? WHERE id=?");
                $s->execute([$username, $email, $hashToStore, $fullName, $role, $allowedViewsJson, $canAccessClosed, $mustChangePwd, $isActive, $nowSql, $userId]);
            } else {
                $s = $pdo->prepare("INSERT INTO users (id, username, email, passwordHash, fullName, role, allowedViews, canAccessClosedSessions, mustChangePassword, isActive, createdAt, updatedAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
                $s->execute([$userId, $username, $email, $hashToStore, $fullName, $role, $allowedViewsJson, $canAccessClosed, $mustChangePwd, $isActive, $nowSql, $nowSql]);
            }
            echo json_encode(["success" => true]);
        } elseif ($method === 'DELETE' && $id) {
            $auth->requireAdmin($session);
            if ($id === $session['userId']) {
                gesimmoJson(400, ['message' => 'Vous ne pouvez pas supprimer votre propre compte connecté.']);
            }
            $pdo->prepare("DELETE FROM authSessions WHERE userId=?")->execute([$id]);
            $pdo->prepare("DELETE FROM users WHERE id=?")->execute([$id]);
            echo json_encode(["success" => true]);
        }
        break;

    case 'meterReadings':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['waterMeters', 'electricityMeters']);
            $auth->requireAnyView($session, ['tenants', 'recovery', 'encaissements', 'reports']);
            $tenantFilter = $_GET['tenantId'] ?? null;
            if ($tenantFilter) {
                $st = $pdo->prepare("SELECT * FROM meterReadings WHERE tenantId = ? ORDER BY readingDate DESC, id DESC");
                $st->execute([$tenantFilter]);
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            } else {
                $rows = $pdo->query("SELECT * FROM meterReadings ORDER BY readingDate DESC, id DESC")->fetchAll(PDO::FETCH_ASSOC);
            }
            $elecOk = $licenseClient->isModuleActive('electricityMeters');
            $waterOk = $licenseClient->isModuleActive('waterMeters');
            $rows = array_values(array_filter($rows, function ($r) use ($elecOk, $waterOk) {
                if (($r['meterType'] ?? '') === 'water') return $waterOk;
                if (($r['meterType'] ?? '') === 'electricity') return $elecOk;
                return true;
            }));
            foreach ($rows as &$r) {
                $r['previousIndex'] = (float)$r['previousIndex'];
                $r['newIndex'] = (float)$r['newIndex'];
                $r['consumption'] = (float)$r['consumption'];
                $r['unitPrice'] = (float)$r['unitPrice'];
                $r['amount'] = (float)$r['amount'];
            }
            echo json_encode($rows);
        }
        break;

    case 'meterTariffs':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['waterMeters', 'electricityMeters']);
            $auth->requireAnyView($session, ['tenants', 'recovery', 'encaissements', 'reports']);
            $tenantFilter = $_GET['tenantId'] ?? null;
            if ($tenantFilter) {
                $st = $pdo->prepare("SELECT * FROM meterTariffs WHERE tenantId = ? ORDER BY effectiveFrom DESC, createdAt DESC");
                $st->execute([$tenantFilter]);
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            } else {
                $rows = $pdo->query("SELECT * FROM meterTariffs ORDER BY effectiveFrom DESC, createdAt DESC")->fetchAll(PDO::FETCH_ASSOC);
            }
            $elecOk = $licenseClient->isModuleActive('electricityMeters');
            $waterOk = $licenseClient->isModuleActive('waterMeters');
            $rows = array_values(array_filter($rows, function ($r) use ($elecOk, $waterOk) {
                if (($r['meterType'] ?? '') === 'water') return $waterOk;
                if (($r['meterType'] ?? '') === 'electricity') return $elecOk;
                return true;
            }));
            foreach ($rows as &$r) {
                $r['unitPrice'] = (float)$r['unitPrice'];
            }
            echo json_encode($rows);
        }
        break;

    case 'meterAuditLogs':
        if ($method === 'GET') {
            $licenseClient->requireAnyModule(['waterMeters', 'electricityMeters']);
            $auth->requireAnyView($session, ['tenants', 'recovery', 'encaissements', 'reports']);
            $tenantFilter = $_GET['tenantId'] ?? null;
            if ($tenantFilter) {
                $st = $pdo->prepare("SELECT * FROM meterAuditLogs WHERE tenantId = ? ORDER BY createdAt DESC");
                $st->execute([$tenantFilter]);
                $rows = $st->fetchAll(PDO::FETCH_ASSOC);
            } else {
                $rows = $pdo->query("SELECT * FROM meterAuditLogs ORDER BY createdAt DESC")->fetchAll(PDO::FETCH_ASSOC);
            }
            $elecOk = $licenseClient->isModuleActive('electricityMeters');
            $waterOk = $licenseClient->isModuleActive('waterMeters');
            $rows = array_values(array_filter($rows, function ($r) use ($elecOk, $waterOk) {
                if (($r['meterType'] ?? '') === 'water') return $waterOk;
                if (($r['meterType'] ?? '') === 'electricity') return $elecOk;
                return true;
            }));
            echo json_encode($rows);
        }
        break;

    case 'saveTenantMeterConfig':
        if ($method === 'POST') {
            $auth->requireAnyView($session, ['tenants']);
            if (array_key_exists('electricityMeterInitialized', $input) || array_key_exists('electricityInitialIndex', $input) || array_key_exists('electricityUnitPrice', $input)) {
                $licenseClient->requireModule('electricityMeters');
            }
            if (array_key_exists('waterMeterInitialized', $input) || array_key_exists('waterInitialIndex', $input) || array_key_exists('waterUnitPrice', $input)) {
                $licenseClient->requireModule('waterMeters');
            }
            $tenantId = $input['tenantId'] ?? '';
            $reason = $input['reason'] ?? null;
            $actorId = $session['userId'];
            $actorName = $session['fullName'];

            $nowSql = date('Y-m-d H:i:s');
            $pdo->beginTransaction();
            try {
                $tStmt = $pdo->prepare("SELECT * FROM tenants WHERE id = ? FOR UPDATE");
                $tStmt->execute([$tenantId]);
                $tenant = $tStmt->fetch(PDO::FETCH_ASSOC);
                if (!$tenant) {
                    $pdo->rollBack();
                    http_response_code(404);
                    echo json_encode(["message" => "Locataire introuvable."]);
                    exit;
                }

                $tariffsAdded = [];
                $configs = [
                    'electricity' => [
                        'hasInput' => array_key_exists('electricityMeterInitialized', $input) || array_key_exists('electricityInitialIndex', $input) || array_key_exists('electricityUnitPrice', $input),
                        'initFlag' => $input['electricityMeterInitialized'] ?? null,
                        'initIdx' => $input['electricityInitialIndex'] ?? null,
                        'price' => $input['electricityUnitPrice'] ?? null,
                        'initCol' => 'electricityMeterInitialized',
                        'initIdxCol' => 'electricityInitialIndex',
                        'lastIdxCol' => 'electricityLastIndex',
                        'priceCol' => 'electricityUnitPrice',
                        'label' => 'électricité'
                    ],
                    'water' => [
                        'hasInput' => array_key_exists('waterMeterInitialized', $input) || array_key_exists('waterInitialIndex', $input) || array_key_exists('waterUnitPrice', $input),
                        'initFlag' => $input['waterMeterInitialized'] ?? null,
                        'initIdx' => $input['waterInitialIndex'] ?? null,
                        'price' => $input['waterUnitPrice'] ?? null,
                        'initCol' => 'waterMeterInitialized',
                        'initIdxCol' => 'waterInitialIndex',
                        'lastIdxCol' => 'waterLastIndex',
                        'priceCol' => 'waterUnitPrice',
                        'label' => 'eau'
                    ]
                ];

                foreach ($configs as $meterType => $cfg) {
                    if (!$cfg['hasInput']) continue;
                    $prevInit = !empty($tenant[$cfg['initCol']]);
                    if ($cfg['initFlag'] === true || $prevInit) {
                        $cntStmt = $pdo->prepare("SELECT COUNT(*) FROM meterReadings WHERE tenantId = ? AND meterType = ? AND status != 'annule'");
                        $cntStmt->execute([$tenantId, $meterType]);
                        $activeCount = (int)$cntStmt->fetchColumn();

                        $parsedInit = ($cfg['initIdx'] !== null && $cfg['initIdx'] !== '') ? (float)$cfg['initIdx'] : (float)($tenant[$cfg['initIdxCol']] ?? 0);
                        $parsedPrice = ($cfg['price'] !== null && $cfg['price'] !== '') ? (float)$cfg['price'] : (float)($tenant[$cfg['priceCol']] ?? 0);

                        if ($parsedInit < 0) {
                            throw new Exception("L'index initial ({$cfg['label']}) doit être positif ou nul.");
                        }
                        if ($parsedPrice < 0) {
                            throw new Exception("Le tarif unitaire ({$cfg['label']}) doit être positif ou nul.");
                        }
                        if ($activeCount > 0 && $cfg['initIdx'] !== null && $tenant[$cfg['initIdxCol']] !== null && abs($parsedInit - (float)$tenant[$cfg['initIdxCol']]) > 0.001) {
                            throw new Exception("Impossible de modifier l'index initial {$cfg['label']} car des relevés validés existent déjà.");
                        }

                        $prevPrice = $tenant[$cfg['priceCol']];
                        $tenant[$cfg['initCol']] = 1;
                        $tenant[$cfg['initIdxCol']] = $parsedInit;
                        if ($activeCount === 0) {
                            $tenant[$cfg['lastIdxCol']] = $parsedInit;
                        }
                        $tenant[$cfg['priceCol']] = $parsedPrice;

                        $priceChanged = !$prevInit || $prevPrice === null || abs((float)$prevPrice - $parsedPrice) > 0.001;
                        if ($priceChanged) {
                            $pdo->prepare("UPDATE meterTariffs SET effectiveTo = ? WHERE tenantId = ? AND meterType = ? AND effectiveTo IS NULL")
                                ->execute([$nowSql, $tenantId, $meterType]);
                            $tfId = gesimmoUuid();
                            $tfReason = $reason ?: (!$prevInit ? 'Initialisation compteur' : 'Mise à jour tarifaire');
                            $pdo->prepare("INSERT INTO meterTariffs (id, tenantId, meterType, unitPrice, effectiveFrom, changedBy, changedByName, createdAt, reason) VALUES (?,?,?,?,?,?,?,?,?)")
                                ->execute([$tfId, $tenantId, $meterType, $parsedPrice, $nowSql, $actorId, $actorName, $nowSql, $tfReason]);
                            $tariffsAdded[] = [
                                'id' => $tfId, 'tenantId' => $tenantId, 'meterType' => $meterType,
                                'unitPrice' => $parsedPrice, 'effectiveFrom' => $nowSql, 'changedBy' => $actorId,
                                'changedByName' => $actorName, 'createdAt' => $nowSql, 'reason' => $tfReason
                            ];

                            $logId = gesimmoUuid();
                            $pdo->prepare("INSERT INTO meterAuditLogs (id, action, tenantId, meterType, previousValue, newValue, userId, userName, reason, createdAt) VALUES (?,?,?,?,?,?,?,?,?,?)")
                                ->execute([
                                    $logId, !$prevInit ? 'meter_initialized' : 'tariff_changed', $tenantId, $meterType,
                                    !$prevInit ? null : (string)$prevPrice,
                                    "Index={$tenant[$cfg['lastIdxCol']]}, Tarif={$parsedPrice} FCFA",
                                    $actorId, $actorName, $tfReason, $nowSql
                                ]);
                        }
                    }
                }

                $pdo->prepare("UPDATE tenants SET electricityMeterInitialized=?, electricityInitialIndex=?, electricityLastIndex=?, electricityUnitPrice=?, waterMeterInitialized=?, waterInitialIndex=?, waterLastIndex=?, waterUnitPrice=? WHERE id=?")
                    ->execute([
                        !empty($tenant['electricityMeterInitialized']) ? 1 : 0,
                        $tenant['electricityInitialIndex'],
                        $tenant['electricityLastIndex'],
                        $tenant['electricityUnitPrice'],
                        !empty($tenant['waterMeterInitialized']) ? 1 : 0,
                        $tenant['waterInitialIndex'],
                        $tenant['waterLastIndex'],
                        $tenant['waterUnitPrice'],
                        $tenantId
                    ]);

                $pdo->commit();
                echo json_encode(["success" => true, "tenant" => $tenant, "tariffsAdded" => $tariffsAdded]);
            } catch (\Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                http_response_code(400);
                echo json_encode(["message" => $e->getMessage()]);
            }
        }
        break;

    case 'collectPayment':
        if ($method === 'POST') {
            $licenseClient->requireModule('recovery');
            $auth->requireAnyView($session, ['recovery']);
            $payment = $input['payment'] ?? null;
            $actorId = $session['userId'];
            $actorName = $session['fullName'];
            $elecReadingInput = $input['electricityReading'] ?? null;
            $waterReadingInput = $input['waterReading'] ?? null;
            if ($elecReadingInput) {
                $licenseClient->requireModule('electricityMeters');
            }
            if ($waterReadingInput) {
                $licenseClient->requireModule('waterMeters');
            }

            if (!$payment || empty($payment['tenantId']) || empty($payment['sessionId'])) {
                http_response_code(400);
                echo json_encode(["message" => "Données d'encaissement incomplètes."]);
                exit;
            }

            $requireOpenSessionOrAdmin($payment['sessionId']);

            $pdo->beginTransaction();
            try {
                $agency = $pdo->query("SELECT * FROM agency ORDER BY id DESC LIMIT 1")->fetch(PDO::FETCH_ASSOC) ?: [];
                $tStmt = $pdo->prepare("SELECT * FROM tenants WHERE id = ? FOR UPDATE");
                $tStmt->execute([$payment['tenantId']]);
                $tenant = $tStmt->fetch(PDO::FETCH_ASSOC);
                if (!$tenant) throw new Exception("Locataire introuvable.");

                $sStmt = $pdo->prepare("SELECT * FROM sessions WHERE id = ?");
                $sStmt->execute([$payment['sessionId']]);
                $sessionRow = $sStmt->fetch(PDO::FETCH_ASSOC);
                if (!$sessionRow) throw new Exception("Session de recouvrement introuvable.");

                $paymentId = !empty($payment['id']) ? $payment['id'] : gesimmoUuid();
                $dupStmt = $pdo->prepare("SELECT COUNT(*) FROM payments WHERE id = ?");
                $dupStmt->execute([$paymentId]);
                if ((int)$dupStmt->fetchColumn() > 0) {
                    http_response_code(409);
                    throw new Exception("Cet encaissement a déjà été enregistré.");
                }

                if (($payment['period'] ?? '') !== 'Caution / Dépôt de garantie') {
                    $sessDup = $pdo->prepare("SELECT COUNT(*) FROM payments WHERE tenantId = ? AND sessionId = ? AND period != 'Caution / Dépôt de garantie'");
                    $sessDup->execute([$tenant['id'], $sessionRow['id']]);
                    if ((int)$sessDup->fetchColumn() > 0) {
                        http_response_code(409);
                        throw new Exception("Un encaissement actif existe déjà pour ce locataire sur cette session.");
                    }
                }

                $rentPaid = (float)($payment['rentPaid'] ?? 0);
                $pitFee = (float)($payment['pitFee'] ?? 0);
                $electricityFee = (float)($payment['electricityFee'] ?? 0);
                $waterFee = (float)($payment['waterFee'] ?? 0);
                if ($rentPaid < 0 || $pitFee < 0 || $electricityFee < 0 || $waterFee < 0) {
                    throw new Exception("Les montants ne peuvent pas être négatifs.");
                }

                $nowSql = date('Y-m-d H:i:s');
                $createdReadings = [];
                $electricityReadingId = null;
                $waterReadingId = null;
                $electricityFeeSource = 'manual';
                $waterFeeSource = 'manual';

                $meterInputs = ['electricity' => $elecReadingInput, 'water' => $waterReadingInput];
                foreach ($meterInputs as $mType => $mInput) {
                    if (!$mInput) continue;
                    $isElec = ($mType === 'electricity');
                    $enabled = $isElec ? !empty($agency['electricityMeterEnabled']) : !empty($agency['waterMeterEnabled']);
                    if (!$enabled) throw new Exception("La gestion du compteur " . ($isElec ? 'électricité' : 'eau') . " est désactivée par l'agence.");

                    $initialized = $isElec ? !empty($tenant['electricityMeterInitialized']) : !empty($tenant['waterMeterInitialized']);
                    if (!$initialized) throw new Exception("Le compteur " . ($isElec ? 'électricité' : 'eau') . " de ce locataire n'est pas encore initialisé.");

                    $lastStmt = $pdo->prepare("SELECT newIndex FROM meterReadings WHERE tenantId = ? AND meterType = ? AND status != 'annule' ORDER BY readingDate DESC, id DESC LIMIT 1");
                    $lastStmt->execute([$tenant['id'], $mType]);
                    $lastRow = $lastStmt->fetch(PDO::FETCH_ASSOC);
                    $previousIndex = $lastRow ? (float)$lastRow['newIndex'] : (float)(($isElec ? $tenant['electricityInitialIndex'] : $tenant['waterInitialIndex']) ?? 0);

                    if (isset($mInput['expectedPreviousIndex']) && abs((float)$mInput['expectedPreviousIndex'] - $previousIndex) > 0.001) {
                        http_response_code(409);
                        throw new Exception("L'index de référence (" . ($isElec ? 'électricité' : 'eau') . ") a changé ($previousIndex). Actualisez avant de valider.");
                    }

                    $newIndex = (float)($mInput['newIndex'] ?? -1);
                    if ($newIndex < 0) throw new Exception("Le nouvel index (" . ($isElec ? 'électricité' : 'eau') . ") est invalide ou négatif.");
                    if ($newIndex < $previousIndex) throw new Exception("Le nouvel index (" . ($isElec ? 'électricité' : 'eau') . ") ($newIndex) ne peut pas être inférieur au dernier index validé ($previousIndex).");

                    $unitPrice = (float)(($isElec ? $tenant['electricityUnitPrice'] : $tenant['waterUnitPrice']) ?? 0);
                    if ($unitPrice < 0) throw new Exception("Tarif unitaire invalide.");

                    $consumption = round($newIndex - $previousIndex, 2);
                    $amount = (float)round($consumption * $unitPrice);
                    $rId = gesimmoUuid();

                    $pdo->prepare("INSERT INTO meterReadings (id, tenantId, propertyId, paymentId, sessionId, meterType, previousIndex, newIndex, consumption, unitPrice, amount, readingDate, userId, userName, status, paymentPeriod) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                        ->execute([$rId, $tenant['id'], $tenant['propertyId'], $paymentId, $sessionRow['id'], $mType, $previousIndex, $newIndex, $consumption, $unitPrice, $amount, $nowSql, $actorId, $actorName, 'valide', $payment['period']]);

                    $logId = gesimmoUuid();
                    $pdo->prepare("INSERT INTO meterAuditLogs (id, action, tenantId, meterType, readingId, paymentId, previousValue, newValue, userId, userName, createdAt) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
                        ->execute([$logId, 'reading_created', $tenant['id'], $mType, $rId, $paymentId, (string)$previousIndex, "$newIndex (Conso: $consumption, Montant: $amount FCFA @ $unitPrice F)", $actorId, $actorName, $nowSql]);

                    $createdReadings[] = [
                        'id' => $rId, 'tenantId' => $tenant['id'], 'propertyId' => $tenant['propertyId'], 'paymentId' => $paymentId,
                        'sessionId' => $sessionRow['id'], 'meterType' => $mType, 'previousIndex' => $previousIndex, 'newIndex' => $newIndex,
                        'consumption' => $consumption, 'unitPrice' => $unitPrice, 'amount' => $amount, 'readingDate' => $nowSql,
                        'userId' => $actorId, 'userName' => $actorName, 'status' => 'valide', 'paymentPeriod' => $payment['period']
                    ];

                    if ($isElec) {
                        $electricityFee = $amount;
                        $electricityReadingId = $rId;
                        $electricityFeeSource = 'meter';
                        $tenant['electricityLastIndex'] = $newIndex;
                    } else {
                        $waterFee = $amount;
                        $waterReadingId = $rId;
                        $waterFeeSource = 'meter';
                        $tenant['waterLastIndex'] = $newIndex;
                    }
                }

                $propStmt = $pdo->prepare("SELECT ownerId, commissionRate FROM properties WHERE id = ?");
                $propStmt->execute([$tenant['propertyId']]);
                $propRow = $propStmt->fetch(PDO::FETCH_ASSOC);

                $isCautionLine = (($payment['period'] ?? '') === 'Caution / Dépôt de garantie');
                $appliedCommRate = isset($payment['commissionRate']) && $payment['commissionRate'] !== null
                    ? (float)$payment['commissionRate']
                    : ($propRow && $propRow['commissionRate'] !== null ? (float)$propRow['commissionRate'] : (float)($agency['commissionRate'] ?? 10));
                $appliedCommAmount = (!$isCautionLine && $rentPaid > 0)
                    ? (float)round(($rentPaid * $appliedCommRate) / 100)
                    : 0.0;

                // Recherche du préfinancement actif (priorité session courante, sinon plus ancien actif inter-session)
                $activeTenantPf = null;
                $activeOwnerPf = null;
                if (!$isCautionLine) {
                    $pfTenantStmt = $pdo->prepare("SELECT * FROM preFinancings WHERE sessionId = ? AND tenantId = ? AND status NOT IN ('regularise', 'annule') LIMIT 1");
                    $pfTenantStmt->execute([$sessionRow['id'], $tenant['id']]);
                    $activeTenantPf = $pfTenantStmt->fetch(PDO::FETCH_ASSOC);

                    if (!$activeTenantPf) {
                        $pfTenantAnyStmt = $pdo->prepare("SELECT * FROM preFinancings WHERE tenantId = ? AND status NOT IN ('regularise', 'annule') ORDER BY date ASC LIMIT 1");
                        $pfTenantAnyStmt->execute([$tenant['id']]);
                        $activeTenantPf = $pfTenantAnyStmt->fetch(PDO::FETCH_ASSOC);
                    }

                    if (!$activeTenantPf && $propRow) {
                        $pfOwnerStmt = $pdo->prepare("SELECT * FROM preFinancings WHERE sessionId = ? AND ownerId = ? AND (tenantId IS NULL OR tenantId = '') AND status NOT IN ('regularise', 'annule') LIMIT 1");
                        $pfOwnerStmt->execute([$sessionRow['id'], $propRow['ownerId']]);
                        $activeOwnerPf = $pfOwnerStmt->fetch(PDO::FETCH_ASSOC);

                        if (!$activeOwnerPf) {
                            $pfOwnerAnyStmt = $pdo->prepare("SELECT * FROM preFinancings WHERE ownerId = ? AND (tenantId IS NULL OR tenantId = '') AND status NOT IN ('regularise', 'annule') ORDER BY date ASC LIMIT 1");
                            $pfOwnerAnyStmt->execute([$propRow['ownerId']]);
                            $activeOwnerPf = $pfOwnerAnyStmt->fetch(PDO::FETCH_ASSOC);
                        }
                    }
                }

                $matchedPfSessionId = $activeTenantPf['sessionId'] ?? ($activeOwnerPf['sessionId'] ?? null);
                $isCrossSessionReimbursement = !empty($payment['isPreFinancingReimbursement']) || ($matchedPfSessionId !== null && $matchedPfSessionId !== $sessionRow['id']);

                $extras = is_array($payment['extras'] ?? null) ? $payment['extras'] : [];
                $extrasSum = 0;
                foreach ($extras as $ex) $extrasSum += (float)($ex['amount'] ?? 0);
                $totalAmount = (float)round($rentPaid + $pitFee + $electricityFee + $waterFee + $extrasSum);
                $payDate = !empty($payment['date']) ? date('Y-m-d H:i:s', strtotime($payment['date'])) : $nowSql;

                $pdo->prepare("INSERT INTO payments (id, tenantId, period, rentPaid, pitFee, electricityFee, waterFee, amountPaid, date, status, method, sessionId, extras, previousLastPaidMonth, monthsPaid, prorataDays, collectorId, collectorName, transactionRef, notes, isPreFinancingReimbursement, electricityReadingId, waterReadingId, electricityFeeSource, waterFeeSource, commissionRate, commissionAmount) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                    ->execute([
                        $paymentId, $tenant['id'], $payment['period'], $rentPaid, $pitFee, $electricityFee, $waterFee, $totalAmount,
                        $payDate, $payment['status'] ?? 'À jour', $payment['method'] ?? 'Espèces', $sessionRow['id'], json_encode($extras),
                        $payment['previousLastPaidMonth'] ?? $tenant['lastPaidMonth'], (int)($payment['monthsPaid'] ?? 1),
                        $payment['prorataDays'] ?? null, $actorId, $actorName,
                        $payment['transactionRef'] ?? null, $payment['notes'] ?? null, $isCrossSessionReimbursement ? 1 : 0,
                        $electricityReadingId, $waterReadingId, $electricityFeeSource, $waterFeeSource,
                        $appliedCommRate, $appliedCommAmount
                    ]);

                $monthsCount = (int)($payment['monthsPaid'] ?? 1);
                $finalMonth = $payment['targetMonth'] ?? '';
                if ($finalMonth && preg_match('/^\d{4}-\d{2}$/', $finalMonth)) {
                    for ($i = 1; $i < $monthsCount; $i++) {
                        [$yy, $mm] = array_map('intval', explode('-', $finalMonth));
                        $mm++;
                        if ($mm > 12) { $mm = 1; $yy++; }
                        $finalMonth = sprintf('%04d-%02d', $yy, $mm);
                    }
                    if (empty($tenant['lastPaidMonth']) || $finalMonth > $tenant['lastPaidMonth']) {
                        $tenant['lastPaidMonth'] = $finalMonth;
                    }
                }
                if (($payment['method'] ?? '') === 'Caution') {
                    $tenant['remainingDeposit'] = max(0, (float)$tenant['remainingDeposit'] - $rentPaid);
                }

                $pdo->prepare("UPDATE tenants SET lastPaidMonth=?, remainingDeposit=?, electricityLastIndex=?, waterLastIndex=? WHERE id=?")
                    ->execute([$tenant['lastPaidMonth'], $tenant['remainingDeposit'], $tenant['electricityLastIndex'], $tenant['waterLastIndex'], $tenant['id']]);

                if ($activeTenantPf) {
                    $newNote = !empty($activeTenantPf['notes'])
                        ? $activeTenantPf['notes'] . " | Régularisé suite au remboursement du loyer par {$tenant['firstName']} {$tenant['lastName']}"
                        : "L'agence avait préfinancé le loyer du locataire auprès du propriétaire, puis le locataire a effectué son remboursement, ce qui a entraîné la régularisation du préfinancement.";
                    $pdo->prepare("UPDATE preFinancings SET status='regularise', regularizedAt=?, regularizedPaymentId=?, notes=? WHERE id=?")
                        ->execute([$nowSql, $paymentId, $newNote, $activeTenantPf['id']]);
                } elseif ($activeOwnerPf) {
                    if (!empty($activeOwnerPf['unpaidCount']) && (int)$activeOwnerPf['unpaidCount'] > 1) {
                        $tRent = $rentPaid ?: (float)$tenant['rentAmount'];
                        $cRate = $appliedCommRate;
                        $cAmt = ($tRent * $cRate) / 100;
                        $nRent = $tRent - $cAmt;
                        $subId = gesimmoUuid();
                        $pdo->prepare("INSERT INTO preFinancings (id, ownerId, sessionId, tenantId, propertyId, amount, grossAmount, commissionRate, commissionAmount, netAmount, date, totalTenants, paidCount, unpaidCount, status, regularizedAt, regularizedPaymentId, notes) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
                            ->execute([$subId, $activeOwnerPf['ownerId'], $activeOwnerPf['sessionId'], $tenant['id'], $tenant['propertyId'], $nRent, $tRent, $cRate, $cAmt, $nRent, $activeOwnerPf['date'], 1, 1, 0, 'regularise', $nowSql, $paymentId, "L'agence avait préfinancé le loyer du locataire auprès du propriétaire, puis le locataire a effectué son remboursement, ce qui a entraîné la régularisation du préfinancement."]);
                        $remNet = max(0, (float)$activeOwnerPf['amount'] - $nRent);
                        $remGross = max(0, (float)($activeOwnerPf['grossAmount'] ?? $activeOwnerPf['amount']) - $tRent);
                        $remComm = max(0, (float)($activeOwnerPf['commissionAmount'] ?? 0) - $cAmt);
                        $pdo->prepare("UPDATE preFinancings SET amount=?, grossAmount=?, netAmount=?, commissionAmount=?, unpaidCount=?, paidCount=?, status=?, regularizedAt=? WHERE id=?")
                            ->execute([$remNet, $remGross, $remNet, $remComm, max(0, (int)$activeOwnerPf['unpaidCount'] - 1), (int)($activeOwnerPf['paidCount'] ?? 0) + 1, $remNet <= 0 ? 'regularise' : 'actif', $remNet <= 0 ? $nowSql : null, $activeOwnerPf['id']]);
                    } else {
                        $newNote = !empty($activeOwnerPf['notes'])
                            ? $activeOwnerPf['notes'] . " | Régularisé suite au remboursement du loyer par {$tenant['firstName']} {$tenant['lastName']}"
                            : "L'agence avait préfinancé le loyer du locataire auprès du propriétaire, puis le locataire a effectué son remboursement, ce qui a entraîné la régularisation du préfinancement.";
                        $pdo->prepare("UPDATE preFinancings SET tenantId=?, status='regularise', regularizedAt=?, regularizedPaymentId=?, notes=? WHERE id=?")
                            ->execute([$tenant['id'], $nowSql, $paymentId, $newNote, $activeOwnerPf['id']]);
                    }
                }

                $pdo->commit();
                echo json_encode([
                    "success" => true,
                    "payment" => array_merge($payment, [
                        'id' => $paymentId, 'rentPaid' => $rentPaid, 'pitFee' => $pitFee,
                        'electricityFee' => $electricityFee, 'waterFee' => $waterFee, 'amountPaid' => $totalAmount,
                        'isPreFinancingReimbursement' => $isCrossSessionReimbursement,
                        'commissionRate' => $appliedCommRate, 'commissionAmount' => $appliedCommAmount,
                        'electricityReadingId' => $electricityReadingId, 'waterReadingId' => $waterReadingId,
                        'electricityFeeSource' => $electricityFeeSource, 'waterFeeSource' => $waterFeeSource
                    ]),
                    "tenant" => $tenant,
                    "readings" => $createdReadings
                ]);
            } catch (\Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                if (http_response_code() === 200) http_response_code(400);
                echo json_encode(["message" => $e->getMessage()]);
            }
        }
        break;

    case 'cancelPayment':
        if ($method === 'POST') {
            $licenseClient->requireAnyModule(['recovery', 'operationJournal']);
            $auth->requireAnyView($session, ['recovery', 'operationJournal']);
            $paymentId = $input['paymentId'] ?? '';
            $reason = $input['reason'] ?? 'Annulation recouvrement';
            $actorId = $session['userId'];
            $actorName = $session['fullName'];

            if (!$paymentId) {
                http_response_code(400);
                echo json_encode(["message" => "Identifiant du paiement requis."]);
                exit;
            }

            $pdo->beginTransaction();
            try {
                $pStmt = $pdo->prepare("SELECT * FROM payments WHERE id = ? FOR UPDATE");
                $pStmt->execute([$paymentId]);
                $payment = $pStmt->fetch(PDO::FETCH_ASSOC);
                if (!$payment) {
                    http_response_code(404);
                    throw new Exception("Paiement introuvable ou déjà annulé.");
                }

                if (!empty($payment['sessionId']) && ($session['userRole'] ?? '') !== 'admin') {
                    $sCk = $pdo->prepare("SELECT status FROM sessions WHERE id = ? LIMIT 1");
                    $sCk->execute([$payment['sessionId']]);
                    $sRow = $sCk->fetch(PDO::FETCH_ASSOC);
                    if ($sRow && ($sRow['status'] ?? '') === 'closed') {
                        http_response_code(403);
                        throw new Exception("Accès refusé : impossible d'annuler un paiement d'une session clôturée.");
                    }
                }

                $nowSql = date('Y-m-d H:i:s');
                $rStmt = $pdo->prepare("SELECT * FROM meterReadings WHERE paymentId = ? AND status != 'annule'");
                $rStmt->execute([$paymentId]);
                $readingsToCancel = $rStmt->fetchAll(PDO::FETCH_ASSOC);

                // Contrôle strict de la chaîne chronologique des relevés avant toute annulation
                foreach ($readingsToCancel as $r) {
                    $laterStmt = $pdo->prepare("SELECT id, readingDate, previousIndex, newIndex FROM meterReadings WHERE tenantId = ? AND meterType = ? AND status != 'annule' AND paymentId != ?");
                    $laterStmt->execute([$r['tenantId'], $r['meterType'], $paymentId]);
                    $otherReadings = $laterStmt->fetchAll(PDO::FETCH_ASSOC);
                    foreach ($otherReadings as $other) {
                        $isLaterDate = ($other['readingDate'] > $r['readingDate']);
                        $isSameDateChained = ($other['readingDate'] === $r['readingDate']
                            && (float)$other['previousIndex'] >= (float)$r['newIndex']
                            && ((float)$other['newIndex'] > (float)$r['newIndex'] || (float)$other['previousIndex'] > (float)$r['previousIndex']));
                        if ($isLaterDate || $isSameDateChained) {
                            http_response_code(409);
                            throw new Exception("Annulation impossible : un relevé ultérieur actif existe déjà pour ce compteur. Veuillez d'abord annuler les paiements/relevés plus récents.");
                        }
                    }
                }

                $affectedTypes = [];
                foreach ($readingsToCancel as $r) {
                    $affectedTypes[$r['meterType']] = true;
                    $pdo->prepare("UPDATE meterReadings SET status='annule', cancelledAt=?, cancelledBy=?, cancellationReason=? WHERE id=?")
                        ->execute([$nowSql, $actorId, $reason, $r['id']]);

                    $logId = gesimmoUuid();
                    $pdo->prepare("INSERT INTO meterAuditLogs (id, action, tenantId, meterType, readingId, paymentId, previousValue, newValue, userId, userName, reason, createdAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
                        ->execute([$logId, 'reading_cancelled', $r['tenantId'], $r['meterType'], $r['id'], $paymentId, "{$r['previousIndex']} -> {$r['newIndex']} ({$r['amount']} FCFA)", "ANNULÉ - Index restauré à {$r['previousIndex']}", $actorId, $actorName, $reason, $nowSql]);
                }

                $tStmt = $pdo->prepare("SELECT * FROM tenants WHERE id = ? FOR UPDATE");
                $tStmt->execute([$payment['tenantId']]);
                $tenant = $tStmt->fetch(PDO::FETCH_ASSOC);
                if ($tenant) {
                    if ($payment['method'] === 'Caution') {
                        $tenant['remainingDeposit'] = (float)$tenant['remainingDeposit'] + ((float)$payment['rentPaid'] ?: (float)$payment['amountPaid']);
                    }
                    $tenant['lastPaidMonth'] = $payment['previousLastPaidMonth'] ?? null;

                    if (!empty($affectedTypes['electricity'])) {
                        $lStmt = $pdo->prepare("SELECT newIndex FROM meterReadings WHERE tenantId = ? AND meterType = 'electricity' AND status != 'annule' ORDER BY readingDate DESC, id DESC LIMIT 1");
                        $lStmt->execute([$tenant['id']]);
                        $lRow = $lStmt->fetch(PDO::FETCH_ASSOC);
                        $tenant['electricityLastIndex'] = $lRow ? (float)$lRow['newIndex'] : $tenant['electricityInitialIndex'];
                    }
                    if (!empty($affectedTypes['water'])) {
                        $lStmt = $pdo->prepare("SELECT newIndex FROM meterReadings WHERE tenantId = ? AND meterType = 'water' AND status != 'annule' ORDER BY readingDate DESC, id DESC LIMIT 1");
                        $lStmt->execute([$tenant['id']]);
                        $lRow = $lStmt->fetch(PDO::FETCH_ASSOC);
                        $tenant['waterLastIndex'] = $lRow ? (float)$lRow['newIndex'] : $tenant['waterInitialIndex'];
                    }

                    $pdo->prepare("UPDATE tenants SET remainingDeposit=?, lastPaidMonth=?, electricityLastIndex=?, waterLastIndex=? WHERE id=?")
                        ->execute([$tenant['remainingDeposit'], $tenant['lastPaidMonth'], $tenant['electricityLastIndex'], $tenant['waterLastIndex'], $tenant['id']]);
                }

                $pdo->prepare("UPDATE preFinancings SET status='actif', regularizedAt=NULL, regularizedPaymentId=NULL WHERE regularizedPaymentId=?")
                    ->execute([$paymentId]);
                $pdo->prepare("DELETE FROM payments WHERE id=?")->execute([$paymentId]);

                $pdo->commit();
                echo json_encode(["success" => true, "cancelledReadingsCount" => count($readingsToCancel), "tenant" => $tenant ?: null]);
            } catch (\Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                if (http_response_code() === 200) http_response_code(400);
                echo json_encode(["message" => $e->getMessage()]);
            }
        }
        break;

    case 'correctMeterReading':
        if ($method === 'POST') {
            $auth->requireAdmin($session);
            $readingId = $input['readingId'] ?? '';
            $newIndexInput = $input['newIndex'] ?? null;
            $unitPriceInput = $input['unitPrice'] ?? null;
            $reason = trim((string)($input['reason'] ?? ''));
            $actorId = $session['userId'];
            $actorName = $session['fullName'];

            if ($reason === '') {
                http_response_code(400);
                echo json_encode(["message" => "Un motif justificatif obligatoire est requis."]);
                exit;
            }

            $pdo->beginTransaction();
            try {
                $rStmt = $pdo->prepare("SELECT * FROM meterReadings WHERE id = ? AND status != 'annule' FOR UPDATE");
                $rStmt->execute([$readingId]);
                $reading = $rStmt->fetch(PDO::FETCH_ASSOC);
                if (!$reading) {
                    http_response_code(404);
                    throw new Exception("Relevé introuvable ou annulé.");
                }
                if (!$licenseClient->isModuleActive($reading['meterType'] === 'water' ? 'waterMeters' : 'electricityMeters')) {
                    $pdo->rollBack();
                    $licenseClient->requireModule($reading['meterType'] === 'water' ? 'waterMeters' : 'electricityMeters');
                }

                $latestStmt = $pdo->prepare("SELECT id FROM meterReadings WHERE tenantId = ? AND meterType = ? AND status != 'annule' ORDER BY readingDate DESC, id DESC LIMIT 1");
                $latestStmt->execute([$reading['tenantId'], $reading['meterType']]);
                $latestRow = $latestStmt->fetch(PDO::FETCH_ASSOC);
                if ($latestRow && $latestRow['id'] !== $reading['id']) {
                    throw new Exception("Seul le dernier relevé actif d'un compteur peut être corrigé directement afin de préserver la chaîne des index.");
                }

                if ($newIndexInput === null || $newIndexInput === '' || (float)$newIndexInput < 0) {
                    throw new Exception("Le nouvel index corrigé doit être un nombre positif ou nul.");
                }
                $parsedNewIndex = (float)$newIndexInput;
                if ($parsedNewIndex < (float)$reading['previousIndex']) {
                    throw new Exception("L'index corrigé ($parsedNewIndex) ne peut pas être inférieur à l'index précédent ({$reading['previousIndex']}).");
                }

                $appliedPrice = ($unitPriceInput !== null && $unitPriceInput !== '') ? (float)$unitPriceInput : (float)$reading['unitPrice'];
                if ($appliedPrice < 0) throw new Exception("Tarif unitaire invalide.");

                $nowSql = date('Y-m-d H:i:s');
                $consumption = round($parsedNewIndex - (float)$reading['previousIndex'], 2);
                $amount = (float)round($consumption * $appliedPrice);
                $oldSummary = "{$reading['previousIndex']} -> {$reading['newIndex']} ({$reading['amount']} FCFA @ {$reading['unitPrice']} F)";

                $pdo->prepare("UPDATE meterReadings SET newIndex=?, consumption=?, unitPrice=?, amount=?, status='corrige', correctedAt=?, correctedBy=?, correctionReason=? WHERE id=?")
                    ->execute([$parsedNewIndex, $consumption, $appliedPrice, $amount, $nowSql, $actorId, $reason, $reading['id']]);

                $colLast = ($reading['meterType'] === 'electricity') ? 'electricityLastIndex' : 'waterLastIndex';
                $pdo->prepare("UPDATE tenants SET $colLast=? WHERE id=?")->execute([$parsedNewIndex, $reading['tenantId']]);

                $pStmt = $pdo->prepare("SELECT * FROM payments WHERE id = ?");
                $pStmt->execute([$reading['paymentId']]);
                $payRow = $pStmt->fetch(PDO::FETCH_ASSOC);
                if ($payRow) {
                    $colFee = ($reading['meterType'] === 'electricity') ? 'electricityFee' : 'waterFee';
                    $elecFee = ($reading['meterType'] === 'electricity') ? $amount : (float)$payRow['electricityFee'];
                    $waterFee = ($reading['meterType'] === 'water') ? $amount : (float)$payRow['waterFee'];
                    $extrasArr = json_decode($payRow['extras'] ?: '[]', true) ?: [];
                    $exSum = 0;
                    foreach ($extrasArr as $ex) $exSum += (float)($ex['amount'] ?? 0);
                    $newTotal = (float)round((float)$payRow['rentPaid'] + (float)$payRow['pitFee'] + $elecFee + $waterFee + $exSum);
                    $pdo->prepare("UPDATE payments SET $colFee=?, amountPaid=?, updatedAt=? WHERE id=?")
                        ->execute([$amount, $newTotal, $nowSql, $payRow['id']]);
                }

                $logId = gesimmoUuid();
                $pdo->prepare("INSERT INTO meterAuditLogs (id, action, tenantId, meterType, readingId, paymentId, previousValue, newValue, userId, userName, reason, createdAt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
                    ->execute([$logId, 'reading_corrected', $reading['tenantId'], $reading['meterType'], $reading['id'], $reading['paymentId'], $oldSummary, "{$reading['previousIndex']} -> $parsedNewIndex ($amount FCFA @ $appliedPrice F)", $actorId, $actorName, $reason, $nowSql]);

                $tStmt = $pdo->prepare("SELECT * FROM tenants WHERE id = ?");
                $tStmt->execute([$reading['tenantId']]);
                $updatedTenant = $tStmt->fetch(PDO::FETCH_ASSOC);

                $reading['newIndex'] = $parsedNewIndex;
                $reading['consumption'] = $consumption;
                $reading['unitPrice'] = $appliedPrice;
                $reading['amount'] = $amount;
                $reading['status'] = 'corrige';
                $reading['correctedAt'] = $nowSql;
                $reading['correctedBy'] = $actorId;
                $reading['correctionReason'] = $reason;

                $pdo->commit();
                echo json_encode(["success" => true, "reading" => $reading, "tenant" => $updatedTenant]);
            } catch (\Throwable $e) {
                if ($pdo->inTransaction()) $pdo->rollBack();
                if (http_response_code() === 200) http_response_code(400);
                echo json_encode(["message" => $e->getMessage()]);
            }
        }
        break;

    case 'checkReminders':
        $auth->requireAdmin($session);
        $agency = $pdo->query("SELECT * FROM agency LIMIT 1")->fetch(PDO::FETCH_ASSOC);
        if (!$agency || !$agency['reminderEnabled']) {
            echo json_encode(["message" => "Rappels désactivés"]);
            exit;
        }
        $secrets = $whatsappService->getSecrets();
        if ($secrets['accountSid'] === '' || $secrets['authToken'] === '') {
            gesimmoJson(400, ["message" => "Identifiants Twilio non configurés côté serveur."]);
        }

        $today = new DateTime();
        $tenants = $pdo->query("SELECT * FROM tenants WHERE status = 'Actif'")->fetchAll(PDO::FETCH_ASSOC);

        foreach ($tenants as $tenant) {
            $currentMonth = $today->format('Y-m');
            $paid = $pdo->prepare("SELECT * FROM payments WHERE tenantId = ? AND period = ?");
            $paid->execute([$tenant['id'], $currentMonth]);

            if ($paid->rowCount() === 0) {
                $dueDate = new DateTime($today->format('Y-m-05'));
                $diff = $today->diff($dueDate)->days;

                if ($diff <= $agency['reminderDaysBefore'] && !empty($agency['twilioPhoneNumber'])) {
                    sendSms($secrets['accountSid'], $secrets['authToken'], $agency['twilioPhoneNumber'], $tenant['phone'], "Rappel: Votre loyer est dû le 5 du mois.");
                }
            }
        }
        echo json_encode(["success" => true]);
        break;

    default:
        // Routes dynamiques du module WhatsApp Twilio (/api/whatsapp/*)
        if (strpos($route, 'whatsapp/') === 0) {
            $licenseClient->requireModule('whatsappCampaigns');
        }
        if ($route === 'whatsapp/config') {
            if ($method === 'GET') {
                $auth->requireAnyView($session, ['users', 'whatsappCampaigns']);
                gesimmoJson(200, $whatsappService->getPublicConfig());
            } elseif ($method === 'POST') {
                $auth->requireAdmin($session);
                gesimmoJson(200, $whatsappService->saveConfig($input));
            }
        } elseif ($route === 'whatsapp/test-connection' && $method === 'POST') {
            $auth->requireAdmin($session);
            $res = $whatsappService->testConnection($input);
            gesimmoJson($res['ok'] ? 200 : 400, $res);
        } elseif ($route === 'whatsapp/test-message' && $method === 'POST') {
            $auth->requireAdmin($session);
            gesimmoJson(200, $whatsappService->sendTestMessage($input));
        } elseif ($route === 'whatsapp/templates') {
            if ($method === 'GET') {
                $auth->requireAnyView($session, ['users', 'whatsappCampaigns']);
                gesimmoJson(200, $whatsappService->listTemplates());
            } elseif ($method === 'POST') {
                $auth->requireAdmin($session);
                gesimmoJson(200, $whatsappService->saveTemplate($input));
            }
        } elseif ($route === 'whatsapp/templates/sync' && $method === 'POST') {
            $auth->requireAdmin($session);
            $res = $whatsappService->syncTemplatesFromTwilio();
            gesimmoJson($res['ok'] ? 200 : 400, $res);
        } elseif (preg_match('#^whatsapp/templates/([^/]+)/check-approval$#', $route, $m) && $method === 'POST') {
            $auth->requireAnyView($session, ['users', 'whatsappCampaigns']);
            $res = $whatsappService->checkTemplateApprovalById($m[1]);
            gesimmoJson($res['ok'] ? 200 : 400, $res);
        } elseif (preg_match('#^whatsapp/templates/([^/]+)$#', $route, $m) && $method === 'DELETE') {
            $auth->requireAdmin($session);
            $pdo->prepare("DELETE FROM whatsappTemplates WHERE id=?")->execute([$m[1]]);
            gesimmoJson(200, ['success' => true]);
        } elseif ($route === 'whatsapp/conversations' && $method === 'GET') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            $rows = $pdo->query("SELECT * FROM whatsappConversations ORDER BY updatedAt DESC")->fetchAll(PDO::FETCH_ASSOC);
            gesimmoJson(200, $rows);
        } elseif ($route === 'whatsapp/campaigns/preview' && $method === 'POST') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            $msgMode = ($input['messageMode'] ?? 'template') === 'freeform' ? 'freeform' : 'template';
            $tplText = (string)($input['messageTemplate'] ?? '');
            if ($msgMode === 'template' && !empty($input['templateId']) && $tplText === '') {
                $tSt = $pdo->prepare("SELECT bodyPreview FROM whatsappTemplates WHERE id=?");
                $tSt->execute([$input['templateId']]);
                $tplText = (string)($tSt->fetchColumn() ?: '');
            }
            gesimmoJson(200, $whatsappService->selectAndPreviewRecipients([
                'selectionMode' => $input['selectionMode'] ?? 'all_valid',
                'selectionFilter' => $input['selectionFilter'] ?? [],
                'messageMode' => $msgMode,
                'messageTemplate' => $tplText,
            ]));
        } elseif ($route === 'whatsapp/campaigns') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            if ($method === 'GET') {
                gesimmoJson(200, $whatsappService->listCampaigns());
            } elseif ($method === 'POST') {
                gesimmoJson(201, $whatsappService->createCampaign($input, $session));
            }
        } elseif (preg_match('#^whatsapp/campaigns/([^/]+)$#', $route, $m) && $method === 'GET') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            gesimmoJson(200, $whatsappService->getCampaignDetail($m[1]));
        } elseif (preg_match('#^whatsapp/campaigns/([^/]+)/process-batch$#', $route, $m) && $method === 'POST') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            gesimmoJson(200, $whatsappService->processBatch($m[1], (int)($input['batchSize'] ?? 5)));
        } elseif (preg_match('#^whatsapp/campaigns/([^/]+)/sync-statuses$#', $route, $m) && $method === 'POST') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            gesimmoJson(200, $whatsappService->syncCampaignStatuses($m[1]));
        } elseif (preg_match('#^whatsapp/campaigns/([^/]+)/retry-failed$#', $route, $m) && $method === 'POST') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            gesimmoJson(200, $whatsappService->retryFailed($m[1]));
        } elseif (preg_match('#^whatsapp/campaigns/([^/]+)/cancel$#', $route, $m) && $method === 'POST') {
            $auth->requireAnyView($session, ['whatsappCampaigns']);
            gesimmoJson(200, $whatsappService->cancelPending($m[1]));
        }
        gesimmoJson(404, ['message' => 'Route API introuvable.']);
}
} catch (PDOException $e) {
    error_log("GESIMMO Route [$route] PDO Error: " . $e->getMessage());
    gesimmoJson(500, ['code' => 'DB_QUERY_ERROR', 'message' => 'Erreur de base de données lors du traitement de la requête.']);
} catch (\Throwable $e) {
    error_log("GESIMMO Route [$route] Error: " . $e->getMessage() . " in " . $e->getFile() . ":" . $e->getLine());
    gesimmoJson(500, ['message' => 'Erreur interne du serveur.']);
}
?>
