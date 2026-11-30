"""
Paquete principal de la API de autenticacion.

Servicio construido con FastAPI que autentica usuarios contra un servidor LDAP
(o compatible), gestiona API keys de larga duracion como sustituto de las
credenciales y gestiona sesiones de usuario respaldadas por base de datos
(SQLite, MariaDB o PostgreSQL segun configuracion).
"""
