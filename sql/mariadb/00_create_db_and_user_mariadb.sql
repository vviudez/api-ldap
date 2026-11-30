-- =============================================================================
-- Creacion de la base de datos y del usuario de aplicacion para MariaDB
-- Servicio API (autenticacion LDAP, API keys y sesiones de usuario)
-- =============================================================================
--
-- Este script debe ejecutarse una sola vez, con un usuario administrador
-- (por ejemplo "root"), antes de aplicar el script de esquema
-- "01_schema_mariadb.sql".
--
-- Ejemplo de ejecucion:
--   mysql -u root -p < 00_create_db_and_user_mariadb.sql
-- =============================================================================

-- Creacion de la base de datos con juego de caracteres UTF-8 completo
-- (utf8mb4), necesario para soportar cualquier caracter Unicode (incluidos
-- emojis y caracteres de idiomas no latinos) sin perdida de informacion.
CREATE DATABASE IF NOT EXISTS api_ldap
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

-- =============================================================================
-- *** ATENCION - ADVERTENCIA DE SEGURIDAD ***
-- La contrasena definida a continuacion ('CHANGE_ME_STRONG_PASSWORD') es un
-- valor de EJEMPLO/PLACEHOLDER. Debe sustituirse OBLIGATORIAMENTE por una
-- contrasena fuerte y unica antes de desplegar en cualquier entorno real, y
-- dicha contrasena debe copiarse despues en la variable de entorno
-- DB_PASSWORD (usada por config/config.yaml para interpolar
-- database.mariadb.password). NO dejar este valor por defecto en produccion.
-- =============================================================================
CREATE USER IF NOT EXISTS 'api_ldap_user'@'%'
    IDENTIFIED BY 'CHANGE_ME_STRONG_PASSWORD';

-- Se concede el conjunto de permisos que necesita la aplicacion en su
-- operativa normal: los DML habituales (lectura y escritura de filas) MAS
-- los dos privilegios DDL minimos que necesita
-- "app.db.session.ensure_schema_up_to_date" para poder autorepararse en cada
-- actualizacion futura de la aplicacion (por ejemplo, crear "totp_seeds" al
-- desplegar una version que la incorpore, sin tener que aplicar a mano
-- "01_schema_mariadb.sql" de nuevo cada vez): CREATE (tablas nuevas) e INDEX
-- (indices nuevos en tablas existentes). Deliberadamente NO se concede
-- ALTER ni DROP: esa funcion nunca modifica ni elimina nada que ya exista, y
-- la gestion de cambios de columna en tablas existentes sigue reservada a
-- los scripts SQL versionados y a los administradores de la base de datos.
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, INDEX ON api_ldap.* TO 'api_ldap_user'@'%';

FLUSH PRIVILEGES;
