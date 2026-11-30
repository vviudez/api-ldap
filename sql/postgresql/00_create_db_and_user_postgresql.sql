-- =============================================================================
-- Creacion del rol (usuario) y de la base de datos para PostgreSQL
-- Servicio API (autenticacion LDAP, API keys y sesiones de usuario)
-- =============================================================================
--
-- Este script debe ejecutarse una sola vez, conectado como un rol con
-- privilegios de superusuario (por ejemplo "postgres"), antes de aplicar el
-- script de esquema "01_schema_postgresql.sql".
--
-- Ejemplo de ejecucion:
--   psql -U postgres -f 00_create_db_and_user_postgresql.sql
-- =============================================================================

-- =============================================================================
-- *** ATENCION - ADVERTENCIA DE SEGURIDAD ***
-- La contrasena definida a continuacion ('CHANGE_ME_STRONG_PASSWORD') es un
-- valor de EJEMPLO/PLACEHOLDER. Debe sustituirse OBLIGATORIAMENTE por una
-- contrasena fuerte y unica antes de desplegar en cualquier entorno real, y
-- dicha contrasena debe copiarse despues en la variable de entorno
-- DB_PASSWORD (usada por config/config.yaml para interpolar
-- database.postgresql.password). NO dejar este valor por defecto en
-- produccion.
-- =============================================================================
CREATE ROLE api_ldap_user WITH
    LOGIN
    PASSWORD 'CHANGE_ME_STRONG_PASSWORD';

-- Creacion de la base de datos, con el rol anterior como propietario y
-- codificacion UTF-8 para soportar cualquier caracter Unicode.
CREATE DATABASE api_ldap
    OWNER api_ldap_user
    ENCODING 'UTF8';

-- Se concede el permiso de conexion a la base de datos. Los permisos
-- concretos sobre tablas y vistas (SELECT/INSERT/UPDATE/DELETE, sin DDL) se
-- otorgan en el script "01_schema_postgresql.sql", una vez creado el
-- esquema, mediante GRANT y ALTER DEFAULT PRIVILEGES.
GRANT CONNECT ON DATABASE api_ldap TO api_ldap_user;

-- -----------------------------------------------------------------------------
-- IMPORTANTE: antes de ejecutar "01_schema_postgresql.sql" es necesario
-- conectarse a la base de datos recien creada. Si se usa psql, hacerlo con:
--
--   \c api_ldap
--
-- (o bien invocar psql directamente con "-d api_ldap"), ya que las
-- instrucciones CREATE TABLE/CREATE VIEW/GRANT de ese script deben
-- ejecutarse dentro de la base de datos "api_ldap", no en la base de datos
-- por defecto "postgres".
-- -----------------------------------------------------------------------------
