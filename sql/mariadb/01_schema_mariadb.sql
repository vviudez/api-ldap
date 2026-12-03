-- =============================================================================
-- Esquema de base de datos para MariaDB - Servicio API (autenticacion LDAP,
-- API keys y sesiones de usuario)
-- =============================================================================
--
-- Este script debe ejecutarse DESPUES de "00_create_db_and_user_mariadb.sql",
-- con un usuario que tenga permisos de DDL sobre la base de datos "api_ldap"
-- (por ejemplo "root"), NO con el usuario de aplicacion "api_ldap_user"
-- (que solo tiene permisos DML: SELECT/INSERT/UPDATE/DELETE).
--
-- Ejemplo de ejecucion:
--   mysql -u root -p < 01_schema_mariadb.sql
-- =============================================================================

USE api_ldap;

-- -----------------------------------------------------------------------------
-- Tabla: api_keys
-- Almacena las API keys de larga duracion emitidas para cada usuario, como
-- sustituto de las credenciales LDAP en integraciones automatizadas.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS api_keys (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    key_id        VARCHAR(40)  NOT NULL,               -- Identificador publico corto, ej. "apk_9f3a2b1c"
    key_hash      VARCHAR(255) NOT NULL,               -- HMAC-SHA256 (hex) del secreto completo; nunca el valor en claro
    username      VARCHAR(150) NOT NULL,
    description   VARCHAR(255)          DEFAULT NULL,
    created_at    DATETIME     NOT NULL,
    expires_at    DATETIME     NOT NULL,
    revoked       BOOLEAN      NOT NULL DEFAULT FALSE,
    revoked_at    DATETIME              DEFAULT NULL,
    last_used_at  DATETIME              DEFAULT NULL,
    CONSTRAINT uq_api_keys_key_id UNIQUE (key_id)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- Indices para acelerar las busquedas habituales: listado de claves por
-- usuario y localizacion de claves caducadas.
CREATE INDEX IF NOT EXISTS idx_api_keys_username   ON api_keys (username);
CREATE INDEX IF NOT EXISTS idx_api_keys_expires_at ON api_keys (expires_at);
-- Nota: key_id ya tiene una restriccion UNIQUE, lo que genera un indice
-- implicito adicional; no es necesario crear otro indice manual para ella.

-- -----------------------------------------------------------------------------
-- Tabla: user_sessions
-- Almacena las sesiones de usuario respaldadas por cookie.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS user_sessions (
    id                 INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    token_hash         VARCHAR(255) NOT NULL,          -- HMAC-SHA256 (hex) del token de sesion; nunca el valor en claro
    username           VARCHAR(150) NOT NULL,
    created_at         DATETIME     NOT NULL,
    expires_at         DATETIME     NOT NULL,
    last_activity_at   DATETIME     NOT NULL,
    ip_address         VARCHAR(45)           DEFAULT NULL,
    user_agent         VARCHAR(255)          DEFAULT NULL,
    active             BOOLEAN      NOT NULL DEFAULT TRUE,
    CONSTRAINT uq_user_sessions_token_hash UNIQUE (token_hash)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_user_sessions_username   ON user_sessions (username);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires_at ON user_sessions (expires_at);

-- -----------------------------------------------------------------------------
-- Tabla: api_key_sessions
-- Marca las sesiones creadas con POST /login usando una API key (en lugar de
-- usuario + contrasena) y las enlaza con la clave que las origino: esas
-- sesiones no pueden generar API keys y dejan de valer al revocarse o caducar
-- la clave. Una sesion sin fila aqui se creo con contrasena. Sin claves
-- foraneas, igual que el resto del esquema.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS api_key_sessions (
    session_id   INT UNSIGNED NOT NULL PRIMARY KEY,   -- user_sessions.id
    api_key_id   INT UNSIGNED NOT NULL                -- api_keys.id (clave interna, no el key_id publico)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_api_key_sessions_api_key_id ON api_key_sessions (api_key_id);

-- -----------------------------------------------------------------------------
-- Tabla: auth_rate_limits
-- Contadores del limite de intentos de autenticacion (security.auth_rate_limit):
-- uno por usuario ("pwd:<usuario>"), por IP ("ip:<ip>") y por verificacion
-- TOTP de usuario ("totp:<usuario>"). Se actualizan con UPDATE atomicos para
-- que peticiones simultaneas no puedan superar el limite.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS auth_rate_limits (
    bucket              VARCHAR(200) NOT NULL PRIMARY KEY,  -- pwd:<usuario> | ip:<ip> | totp:<usuario>
    attempts            INT          NOT NULL DEFAULT 0,   -- intentos fallidos o en curso en la ventana actual
    window_started_at   DATETIME              DEFAULT NULL, -- inicio de la ventana (lockout_seconds)
    locked_until        DATETIME              DEFAULT NULL  -- bloqueada hasta esta fecha/hora (UTC)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- Tabla: auth_rate_limit_lockouts
-- Bloqueos seguidos de cada contador de auth_rate_limits, para el bloqueo
-- progresivo opcional (security.auth_rate_limit.progressive_lockout).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS auth_rate_limit_lockouts (
    bucket                VARCHAR(200) NOT NULL PRIMARY KEY,  -- mismo valor que auth_rate_limits.bucket
    consecutive_lockouts  INT          NOT NULL DEFAULT 0,
    last_lockout_at       DATETIME              DEFAULT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- Tabla: audit_log
-- Registro de auditoria de eventos de seguridad relevantes: intentos de
-- inicio de sesion, cierres de sesion, creacion/revocacion de API keys,
-- consultas de grupos, etc.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username     VARCHAR(150)          DEFAULT NULL,
    action       VARCHAR(50)  NOT NULL,   -- LOGIN_SUCCESS | LOGIN_FAILURE | LOGOFF | APIKEY_CREATED | APIKEY_DELETED | GROUPS_QUERY | PROFILE_QUERY | PROFILE_UPDATED | PROFILE_PHOTO_UPDATED | PASSWORD_CHANGED | PASSWORD_RESET_REQUESTED | PASSWORD_RESET_CONFIRMED | TOTP_SEED_CREATED | TOTP_SEED_DELETED | TOTP_VERIFY_SUCCESS | TOTP_VERIFY_FAILURE | TOTP_SEED_PERMANENTLY_DELETED | TOTP_SEED_EMAILED | TOTP_SEED_EMAIL_FAILED | AUTH_RATE_LIMITED
    success      BOOLEAN      NOT NULL,
    ip_address   VARCHAR(45)           DEFAULT NULL,
    details      TEXT                  DEFAULT NULL,
    created_at   DATETIME     NOT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_audit_log_username   ON audit_log (username);
CREATE INDEX IF NOT EXISTS idx_audit_log_created_at ON audit_log (created_at);
CREATE INDEX IF NOT EXISTS idx_audit_log_action     ON audit_log (action);

-- -----------------------------------------------------------------------------
-- Tabla: password_reset_tokens
-- Tokens de un solo uso para el flujo "olvide mi contrasena" (restablecimiento
-- por email). Solo se guarda el hash HMAC-SHA256 del token; el valor en claro se
-- envia unicamente dentro del enlace del correo y nunca se persiste.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id            INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    token_hash    VARCHAR(64)  NOT NULL,           -- HMAC-SHA256 (hex) del token en claro
    username      VARCHAR(150) NOT NULL,
    created_at    DATETIME     NOT NULL,
    expires_at    DATETIME     NOT NULL,
    used          BOOLEAN      NOT NULL DEFAULT FALSE,
    used_at       DATETIME              DEFAULT NULL,
    requested_ip  VARCHAR(45)           DEFAULT NULL,
    CONSTRAINT uq_password_reset_tokens_token_hash UNIQUE (token_hash)
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_username   ON password_reset_tokens (username);
CREATE INDEX IF NOT EXISTS idx_password_reset_tokens_expires_at ON password_reset_tokens (expires_at);

-- -----------------------------------------------------------------------------
-- Tabla: totp_seeds
-- Semillas TOTP (RFC 6238) de autoservicio, con descripcion propia elegida por
-- el usuario. Un mismo usuario puede tener varias filas; POST /totp/verify
-- comprueba un codigo contra TODAS las semillas activas del usuario.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS totp_seeds (
    id                   INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username             VARCHAR(150) NOT NULL,
    description          VARCHAR(255) NOT NULL,
    secret_encrypted     TEXT         NOT NULL,        -- Semilla CIFRADA (token Fernet); nunca en claro ni un simple hash
    algorithm            VARCHAR(10)  NOT NULL DEFAULT 'SHA1',  -- SHA1 | SHA256 | SHA512
    digits               INT          NOT NULL DEFAULT 6,
    period_seconds       INT          NOT NULL DEFAULT 30,
    created_at           DATETIME     NOT NULL,
    last_used_counter    BIGINT                DEFAULT NULL,  -- Anti-reuso: ultimo contador de tiempo aceptado
    last_used_at         DATETIME              DEFAULT NULL,
    revoked              BOOLEAN      NOT NULL DEFAULT FALSE,
    revoked_at           DATETIME              DEFAULT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_totp_seeds_username ON totp_seeds (username);

-- -----------------------------------------------------------------------------
-- Tabla: webauthn_credentials
-- Llaves de seguridad FIDO2/WebAuthn (YubiKey, Thetis, passkeys...) de cada
-- usuario. Solo se guarda la clave PUBLICA. Se busca por credential_id_hash
-- (SHA-256 del id, que puede medir mas de 1300 caracteres en base64url).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id                   INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username             VARCHAR(150) NOT NULL,
    description          VARCHAR(255) NOT NULL,
    credential_id        TEXT         NOT NULL,        -- Id de la credencial en base64url
    credential_id_hash   VARCHAR(64)  NOT NULL UNIQUE, -- SHA-256 (hex) de credential_id
    public_key           TEXT         NOT NULL,        -- Clave publica COSE en base64url
    sign_count           BIGINT       NOT NULL DEFAULT 0,  -- Contador de firmas (deteccion de clones)
    rp_id                VARCHAR(253) NOT NULL,        -- Dominio para el que se registro
    aaguid               VARCHAR(36) DEFAULT NULL,               -- Modelo de autenticador (ceros si no lo revela)
    attestation_format   VARCHAR(32) DEFAULT NULL,               -- none | packed | fido-u2f | tpm ...
    transports           VARCHAR(255) DEFAULT NULL,              -- usb,nfc,ble,internal,hybrid...
    discoverable         BOOLEAN DEFAULT NULL,                   -- La llave guarda la credencial (sirve sin contrasena)
    created_at           DATETIME     NOT NULL,
    last_used_at         DATETIME DEFAULT NULL,
    revoked              BOOLEAN      NOT NULL DEFAULT FALSE,
    revoked_at           DATETIME DEFAULT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_username ON webauthn_credentials (username);

-- -----------------------------------------------------------------------------
-- Tabla: webauthn_user_handles
-- Identificador opaco y aleatorio de cada usuario para WebAuthn (user.id): la
-- llave lo guarda, por eso no es el nombre de usuario.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_user_handles (
    username             VARCHAR(150) NOT NULL PRIMARY KEY,
    user_handle          VARCHAR(64)  NOT NULL UNIQUE, -- 32 bytes aleatorios en base64url
    created_at           DATETIME     NOT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------------------------------
-- Tabla: webauthn_challenges
-- Retos de un solo uso de las ceremonias WebAuthn (se borran al usarse o al
-- caducar).
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id                   VARCHAR(64)  NOT NULL PRIMARY KEY,
    challenge            VARCHAR(128) NOT NULL,        -- Reto en base64url
    purpose              VARCHAR(20)  NOT NULL,        -- register | second_factor | passwordless
    username             VARCHAR(150) DEFAULT NULL,              -- NULL en el acceso sin contrasena
    origin               VARCHAR(255) NOT NULL,        -- Origin desde el que se pidio
    created_at           DATETIME     NOT NULL,
    expires_at           DATETIME     NOT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires_at ON webauthn_challenges (expires_at);

-- -----------------------------------------------------------------------------
-- Tabla: webauthn_sessions
-- Marca las sesiones abiertas con una llave de seguridad sin contrasena y las
-- enlaza con la llave: dejan de valer al revocarla, y para generar API keys
-- deben enviar la contrasena.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_sessions (
    session_id           INT          NOT NULL PRIMARY KEY,  -- user_sessions.id
    credential_id        INT          NOT NULL               -- webauthn_credentials.id
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

CREATE INDEX IF NOT EXISTS idx_webauthn_sessions_credential_id ON webauthn_sessions (credential_id);

-- -----------------------------------------------------------------------------
-- Tabla: webauthn_model_verifications
-- Llaves cuyo modelo se comprobo al registrarlas (cadena de attestation hasta
-- una raiz del fabricante de ese modelo). Sin fila, el modelo es el que la
-- llave dice ser.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS webauthn_model_verifications (
    credential_id        INT          NOT NULL PRIMARY KEY,  -- webauthn_credentials.id
    aaguid               VARCHAR(36)  NOT NULL,
    verified_at          DATETIME     NOT NULL
) ENGINE=InnoDB
  DEFAULT CHARSET=utf8mb4
  COLLATE=utf8mb4_unicode_ci;

-- =============================================================================
-- Vistas
-- =============================================================================

-- Vista: v_active_api_keys
-- Devuelve unicamente las API keys que estan activas (no revocadas y aun no
-- caducadas) en el momento de la consulta.
CREATE OR REPLACE VIEW v_active_api_keys AS
    SELECT *
      FROM api_keys
     WHERE revoked = FALSE
       AND expires_at > NOW();

-- Vista: v_active_sessions
-- Devuelve unicamente las sesiones de usuario que estan activas y aun no han
-- caducado en el momento de la consulta.
CREATE OR REPLACE VIEW v_active_sessions AS
    SELECT *
      FROM user_sessions
     WHERE active = TRUE
       AND expires_at > NOW();

-- Vista: v_audit_log_last_30_days
-- Devuelve las entradas de auditoria generadas en los ultimos 30 dias,
-- pensada para paneles de monitorizacion y revisiones periodicas.
CREATE OR REPLACE VIEW v_audit_log_last_30_days AS
    SELECT *
      FROM audit_log
     WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY);

-- Vista: v_active_password_reset_tokens
-- Devuelve unicamente los tokens de restablecimiento de contrasena que estan
-- vigentes (no usados y aun no caducados) en el momento de la consulta.
CREATE OR REPLACE VIEW v_active_password_reset_tokens AS
    SELECT *
      FROM password_reset_tokens
     WHERE used = FALSE
       AND expires_at > NOW();

-- Vista: v_active_totp_seeds
-- Devuelve unicamente las semillas TOTP que no han sido revocadas.
CREATE OR REPLACE VIEW v_active_totp_seeds AS
    SELECT *
      FROM totp_seeds
     WHERE revoked = FALSE;
