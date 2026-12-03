<?php
/**
 * Modèle de configuration de déploiement GESIMMO Pro (Architecture mono-agence indépendante)
 * Copier ce fichier vers config/config.local.php et renseigner les paramètres MySQL de votre hébergement.
 * Ne jamais commiter config/config.local.php ni l'exposer publiquement.
 */
return [
    'APP_VERSION' => '1.1.0',

    // Base de données MySQL / MariaDB (LWS / Apache)
    'DB_HOST' => 'localhost',
    'DB_NAME' => 'gesimmo_pro',
    'DB_USER' => 'gesimmo_user',
    'DB_PASS' => 'CHANGE_ME_STRONG_PASSWORD',
    'DB_CHARSET' => 'utf8mb4',

    // Cookies de session ('auto' | true | false)
    'COOKIE_SECURE' => 'auto',

    // Serveur central de gestion des licences & modules (Alliance Informatique)
    'CENTRAL_API_URL' => 'https://licence.allianceinformatique.net/api/',
    // Clé publique RSA-2048 PEM copiée depuis https://licence.allianceinformatique.net/admin/?tab=settings
    'CENTRAL_PUBLIC_KEY' => '',
    // Clé publique précédente (optionnelle, uniquement lors d'une rotation contrôlée des clés RSA)
    'CENTRAL_PUBLIC_KEY_PREVIOUS' => '',
    'CENTRAL_PUBLIC_KEY_PATH' => '',
    'LICENSE_SYNC_INTERVAL_SECONDS' => 900,
    'DEFAULT_OFFLINE_GRACE_HOURS' => 168,
    'LEGACY_TRANSITION_DAYS' => 30,

    // Configuration serveur Twilio WhatsApp Business API (laisser vide si configuré via fichier chiffré UI)
    'TWILIO_ACCOUNT_SID' => '',
    'TWILIO_AUTH_TOKEN' => '',
    'TWILIO_WHATSAPP_FROM' => '',
    'TWILIO_STATUS_CALLBACK_URL' => '',
    'TWILIO_CONFIG_ENCRYPTION_KEY' => '',

    // Taille maximale autorisée (en octets) pour la signature et le cachet numériques (défaut : 3 Mo)
    'MAX_VISUAL_ASSET_BYTES' => 3145728,
];
