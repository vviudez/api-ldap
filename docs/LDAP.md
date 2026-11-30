# LDAP

El servicio delega la verificacion de identidad de los usuarios en un servidor **OpenLDAP** (o
cualquier directorio compatible con LDAP v3), a traves de `app.services.ldap_service.LdapService`,
implementado sobre la libreria `ldap3`. Este documento explica la seccion `ldap` de la
configuracion (ver tambien [CONFIGURATION.md](CONFIGURATION.md) para la tabla completa de
claves), el pool de servidores y el patron de autenticacion de doble *bind*.

## Configuracion relevante

```yaml
ldap:
  connection_strategy: "ROUND_ROBIN"   # ACTIVE_PASSIVE | ROUND_ROBIN
  use_ssl: true
  use_tls: false
  verify_certificate: true                   # por defecto false; ver mas abajo
  # ca_certs_file: "/config/ca-interna.pem"   # solo si el certificado es de una CA interna
  timeout_seconds: 5
  pool_lifetime_seconds: 3600
  servers:
    - host: "ldap1.midominio.local"
      port: 636
      priority: 1
    - host: "ldap2.midominio.local"
      port: 636
      priority: 2
  bind_dn: "cn=svc-api,ou=service-accounts,dc=midominio,dc=local"
  bind_password: "${LDAP_BIND_PASSWORD}"
  base_dn: "dc=midominio,dc=local"
  user_search_base: "ou=users,dc=midominio,dc=local"
  user_search_filter: "(&(objectClass=inetOrgPerson)(uid={username}))"
  attributes:
    username: "uid"
    display_name: "cn"
    email: "mail"
    member_of: "memberOf"
```

- `use_ssl` habilita **LDAPS** (TLS implicito en el propio socket, puerto habitual 636).
- `use_tls` habilita **STARTTLS** (negociacion de TLS sobre una conexion inicialmente en claro,
  puerto habitual 389). No tiene sentido activar ambos a la vez: si `use_ssl` ya esta activo, el
  servicio no intenta negociar STARTTLS sobre esa misma conexion.
- `verify_certificate` decide si se valida el certificado del servidor, y `ca_certs_file` permite
  confiar en una CA interna (ver la seccion siguiente).
- `user_search_filter` acepta el marcador `{username}`, que se sustituye por el nombre de
  usuario que intenta autenticarse (mediante `.format(username=username)`) antes de ejecutar la
  busqueda.
  Si el filtro admite varios identificadores para el mismo usuario (por ejemplo
  `(|(uid={username})(mail={username}))`), tengase en cuenta que el limite de intentos de login
  (`security.auth_rate_limit`) cuenta por el identificador tecleado: `jdoe` y
  `jdoe@midominio.local` tendrian contadores distintos, y el atacante dispondria de
  `max_attempts` intentos por cada alias. Con el filtro por defecto (solo `uid`) no ocurre.
- `attributes` permite adaptar el servicio a esquemas de directorio distintos del `inetOrgPerson`
  estandar; por ejemplo, en Active Directory suele usarse `sAMAccountName` en lugar de `uid` para
  `attributes.username`.

## Validacion del certificado del servidor

`ldap.verify_certificate` decide si, con LDAPS o STARTTLS, se valida el certificado del servidor:
la cadena de confianza y que el nombre de host del certificado (SAN DNS, o el CN si el
certificado no tiene SAN) coincida con `servers[].host`.

- **`false` (valor por defecto, como en versiones anteriores a la 1.8):** la conexion va cifrada
  pero se acepta **cualquier** certificado. Quien pudiera interponerse en la red (ARP/DNS
  spoofing) capturaria la contrasena de `bind_dn` y la de cada usuario que inicia sesion. La
  aplicacion lo avisa en el log al arrancar.
- **`true` (recomendado):** el servicio construye un `ldap3.Tls` con `validate=CERT_REQUIRED`
  (ver `LdapService._build_server_pool` y `app.core.tls`).

Con `verify_certificate: true`:

- **Certificado de una CA publica** (Let's Encrypt, etc.): no hay que configurar nada; se usa el
  almacen de CAs del sistema (paquete `ca-certificates`, incluido en la imagen Docker).
- **Certificado de una CA interna**: indique en `ca_certs_file` un fichero PEM con esa CA (o
  varias concatenadas, p.ej. raiz + intermedia). En Docker, coloquelo en el volumen `/config`
  (`ca_certs_file: "/config/ca-interna.pem"`). Con esta opcion se confia **solo** en las CAs del
  fichero, no en las del sistema.
- `servers[].host` debe ser un nombre que figure en el certificado: conectar por IP, o por un
  alias que no este en el SAN, falla aunque la CA sea correcta.
- El fichero se comprueba al arrancar (existe y contiene PEM valido): un error ahi impide
  arrancar el servicio con un mensaje claro, en lugar de fallar en el primer login.
- Las *referrals* LDAP no se siguen (`auto_referrals=False`): `ldap3` las seguiria por defecto
  hacia cualquier host, con las mismas credenciales y sin esta validacion de certificado. El
  servicio solo se conecta a los servidores de `ldap.servers`.

Un certificado rechazado se manifiesta como `503 El servicio de autenticacion no esta
disponible` en el login, con el detalle (`certificate verify failed` o `doesn't match any name`)
en el log de la aplicacion. Para inspeccionar el certificado que presenta el servidor:

```bash
openssl s_client -connect ldap1.midominio.local:389 -starttls ldap -showcerts </dev/null   # STARTTLS
openssl s_client -connect ldap1.midominio.local:636 -showcerts </dev/null                  # LDAPS
```

## Pool de servidores: `ACTIVE_PASSIVE` frente a `ROUND_ROBIN`

La configuracion permite declarar **varios servidores LDAP** en `ldap.servers`, cada uno con una
`priority`. A partir de esa lista, `LdapService` construye un unico `ldap3.ServerPool`, que es
quien decide, en cada conexion nueva, contra que servidor fisico conectarse. La estrategia se
selecciona con `ldap.connection_strategy`:

- **`ACTIVE_PASSIVE`** (se traduce internamente en la estrategia `ldap3.FIRST`): los servidores
  se ordenan por `priority` ascendente y `ldap3` intenta siempre primero el de mayor prioridad
  (menor numero); solo si no esta disponible, pasa al siguiente de la lista. Este es un
  comportamiento de **failover ordenado**: un servidor primario y uno o mas de respaldo, que solo
  entran en juego si el anterior falla.

- **`ROUND_ROBIN`** (se traduce en la estrategia `ldap3.ROUND_ROBIN`): las conexiones sucesivas se
  reparten de forma ciclica entre **todos** los servidores del pool, sin que uno sea "principal".
  Este es un comportamiento de **reparto de carga**: todos los servidores participan por igual en
  condiciones normales.

En ambos casos, si el servidor elegido no responde, `ldap3` puede intentar el siguiente segun su
propia logica interna de gestion del pool. El pool se construye una unica vez, al instanciar
`LdapService`, y se reutiliza para todas las conexiones que abra esa instancia (tanto la conexion
de servicio como las conexiones de validacion de usuario).

## Patron de doble *bind*

La contrasena de un usuario final **nunca** se comprueba reutilizando la conexion de la cuenta de
servicio, ni se guarda en ningun sitio. El flujo de `LdapService.authenticate()` es
deliberadamente de dos pasos independientes:

1. **Bind de servicio.** Se abre (o se reutiliza, ver mas abajo) una conexion autenticada con la
   cuenta de servicio definida en `bind_dn` / `bind_password`. Esta conexion se usa
   **exclusivamente** para buscar usuarios en el directorio, nunca para validar contrasenas de
   usuarios finales.

2. **Busqueda del usuario.** Con la conexion de servicio, se busca bajo `user_search_base` la
   entrada que cumple `user_search_filter` (con `{username}` sustituido), solicitando los
   atributos configurados en `attributes` (incluido `member_of`). El resultado proporciona el DN
   completo del usuario, imprescindible para el paso siguiente.

3. **Bind de usuario, en una conexion completamente NUEVA.** Se crea una segunda conexion,
   independiente de la de servicio, contra el DN encontrado en el paso 2 y con la contrasena
   proporcionada por el usuario. Si el servidor acepta el `bind`, las credenciales son validas; si
   lo rechaza, no lo son. Esta conexion se cierra inmediatamente despues, se use o no.

Este diseno evita dos problemas habituales de las implementaciones simplistas de autenticacion
LDAP:

- Nunca se envia la contrasena del usuario final por el mismo canal/estado que la cuenta de
  servicio, limitando el impacto de un posible problema en esa conexion.
- Se protege frente a un caso conocido de *bypass* de autenticacion: muchos servidores LDAP
  interpretan un `bind` con contrasena **vacia** como un "*bind* anonimo" exitoso. Por eso el
  servicio rechaza explicitamente las contrasenas vacias antes de intentar el `bind` de usuario,
  sin llegar siquiera a contactar con el servidor para ese paso.

### Reutilizacion de la conexion de servicio

A diferencia de la conexion de validacion de usuario (que se crea de nuevo en cada intento, por
diseno), la conexion de servicio se cachea en la instancia de `LdapService` durante como maximo
`pool_lifetime_seconds` segundos, para no repetir el `bind` de servicio en cada busqueda de una
misma peticion. Cada peticion recibe su propio `LdapService` (dependencia
`app.dependencies.get_ldap_service`), que cierra la conexion de servicio con un `unbind` al
terminar la peticion (`LdapService.close`). No se comparte una conexion entre peticiones: la
estrategia sincrona de `ldap3` no es segura entre hilos. Hasta la 1.8.0 la conexion no se cerraba
explicitamente y quedaba abierta hasta que el recolector de Python la liberaba.

## Extraccion de grupos desde `memberOf`

El atributo LDAP configurado en `attributes.member_of` (tipicamente `memberOf`) contiene los
**DNs completos** de los grupos a los que pertenece un usuario, por ejemplo:

```
cn=administradores,ou=groups,dc=midominio,dc=local
```

`LdapService.get_user_groups(username)` obtiene esos DNs completos y devuelve unicamente el
**nombre corto (CN)** de cada grupo, extrayendo el valor del primer componente `cn=` de cada DN
(en el ejemplo anterior, `"administradores"`). Este es el valor que se expone en la respuesta del
endpoint `GET /api/v1/auth/groups` (ver [API.md](API.md)). Si por algun motivo un DN de grupo no
sigue el patron esperado (su primer componente no es `cn=`), se devuelve el DN completo sin
modificar, como mejor alternativa disponible en lugar de perder la informacion.

## Autoservicio de perfil: *bind* como el propio usuario (a diferencia del doble *bind* de `/login`)

`PATCH /api/v1/auth/me` (modificar atributos propios) y `POST /api/v1/auth/password` (cambiar la
propia contrasena) usan un patron de *bind* distinto, e importante de no confundir, con el de
`/login` descrito arriba:

- **`/login` (doble *bind*, solo lectura/comprobacion):** el *bind* de usuario del paso 3 se usa
  UNICAMENTE para comprobar si la contrasena es correcta; la conexion se cierra inmediatamente
  despues, sin haber modificado nada en el directorio.
- **`/me` y `/password` (*bind* como el propio usuario, con escritura):** ambos localizan primero
  el DN del usuario con la conexion de servicio (igual que en `/login`), pero despues abren una
  conexion nueva con *bind* como el propio usuario y la usan DESPUES para escribir en el
  directorio (cambiar `userPassword`, o los atributos solicitados). Esta conexion nunca es la de
  servicio.

La razon de este diseño es de control de acceso, no solo de aislamiento de credenciales: si estas
dos operaciones reutilizaran la conexion de servicio (que normalmente tiene permisos amplios de
lectura/escritura sobre todo el arbol) para escribir, seria la propia API quien decidiria de facto
si un cambio de contrasena o de atributos es valido. Al hacer *bind* como el propio usuario, son
las **ACL de autoservicio configuradas en el servidor LDAP** (tipicamente reglas del tipo "un
usuario puede modificar su propio `userPassword` y sus propios `mail`/`telephoneNumber`/etc., y
ningun otro atributo ni el de nadie mas") las que en ultima instancia autorizan o rechazan cada
cambio. La API se limita a proporcionar el canal (localizar el DN y abrir la conexion), nunca a
arrogarse ese criterio de autorizacion.

Una consecuencia practica de este diseño: **ambos endpoints exigen `current_password` en el
cuerpo de la peticion, independientemente del mecanismo usado para autenticar la peticion HTTP**
(cookie de sesion, bearer o `X-API-Key`). Una sesion o una API key robadas nunca son, por si
solas, suficientes para cambiar la contrasena o los datos de perfil de la victima: quien ataque
tambien necesitaria conocer su contrasena LDAP actual (ver [SECURITY.md](SECURITY.md)).

### Cambio de contrasena: RFC 3062 con *fallback* a `MODIFY_REPLACE`

`LdapService.change_password()` intenta primero la operacion extendida de RFC 3062 ("Password
Modify Extended Operation", expuesta por `ldap3` como
`connection.extend.standard.modify_password(user=dn, old_password=old_password,
new_password=new_password)`). Es el mecanismo estandar y preferible: permite que sea el propio
servidor quien aplique su politica de contrasenas (longitud, historico, complejidad, caducidad,
etc., por ejemplo mediante el overlay `ppolicy` de OpenLDAP) en el mismo paso.

No todos los servidores (ni todas las configuraciones de un mismo servidor) soportan esta
extension. Cuando `ldap3` detecta que no esta soportada (bien porque la propia libreria lanza una
excepcion al comprobar la lista de extensiones anunciadas por el servidor, bien porque el
resultado de la operacion esta relacionado con "operacion no soportada", por ejemplo
`unavailableCriticalExtension`), el servicio hace un **FALLBACK** a un `MODIFY_REPLACE`
convencional sobre el atributo `userPassword`. En ese *fallback*, el valor enviado nunca es la
contrasena en texto claro: se calcula un hash `{SSHA}` (*salted* SHA-1) con
`ldap3.utils.hashed.hashed(HASHED_SALTED_SHA, new_password)`, que la practica totalidad de
esquemas `userPassword` (incluido el de OpenLDAP) reconocen por su prefijo y almacenan tal cual,
sin necesidad de que el servidor lo vuelva a *hashear*.

En ambos casos (RFC 3062 o *fallback*), un resultado LDAP `insufficientAccessRights` se traduce en
`LdapPermissionError` (403 en la API) y un resultado `constraintViolation` (tipicamente una
politica de contrasenas del servidor) se traduce en `LdapPasswordPolicyError` (422 en la API,
incluyendo el mensaje del propio servidor).

### `ldap.self_service_editable_attributes` y el aviso sobre `cn`

`PATCH /api/v1/auth/me` solo permite modificar los atributos incluidos en
`ldap.self_service_editable_attributes` (por defecto `cn`, `mail`, `telephoneNumber` y
`description`); ademas, el propio router rechaza SIEMPRE (aunque se hubieran incluido por error
en esa lista) los atributos de `app.config.PROHIBITED_SELF_SERVICE_ATTRIBUTES`: `userPassword`,
`memberOf`, `uid`, `objectClass`, `dn`, `modifyTimestamp` y `jpegPhoto`, como red de seguridad en
el propio codigo, no solo por configuracion. Esta MISMA constante se usa tambien en un
`field_validator` de `LdapConfig.self_service_editable_attributes` (``app/config.py``), que
rechaza cualquiera de estos atributos ya al CARGAR la configuracion (con un `ConfigError` claro
al arrancar la aplicacion) en lugar de esperar a la primera peticion afectada -- relevante sobre
todo para `jpegPhoto`, que al ser un atributo BINARIO corromperia el dato si se tratara como uno
mas de los atributos de texto de esta lista (ver "Foto de perfil" mas abajo).

**Aviso importante sobre `cn`:** este proyecto asume, por defecto, que el RDN del usuario es
`uid=...` (ver `user_search_filter` y `attributes.username`), en cuyo caso `cn` es un atributo
normal y modificarlo no tiene ningun problema. Sin embargo, si en el esquema LDAP de un despliegue
concreto el RDN del usuario fuera en cambio `cn=...`, intentar modificar `cn` mediante
autoservicio fallaria con el error LDAP `notAllowedOnRDN` (no se puede modificar un atributo que
forma parte del *Relative Distinguished Name* de la propia entrada sin renombrarla). Si ese es el
caso de un despliegue, debe quitarse `"cn"` de `ldap.self_service_editable_attributes` en
`config/config.yaml`.

### `GET /api/v1/auth/me` y el atributo operacional `modifyTimestamp`

A diferencia de `PATCH /api/v1/auth/me` (que MODIFICA atributos), `GET /api/v1/auth/me` es de
solo lectura: devuelve el valor actual de todos los atributos de
`ldap.self_service_editable_attributes` mas los de nombre de usuario/nombre para mostrar (`uid`/
`cn`) y `modifyTimestamp`. Este ultimo es un atributo **operacional**: no lo gestiona el cliente,
lo mantiene el propio servidor LDAP automaticamente cada vez que se modifica la entrada (junto
con `createTimestamp`, que este proyecto no expone). Por eso:

- Se solicita SIEMPRE en la busqueda del usuario (`LdapService._search_user_entry`),
  independientemente de lo configurado en `ldap.self_service_editable_attributes` -- los
  atributos operacionales no se devuelven con un `*` generico en LDAP, hay que nombrarlos
  explicitamente en la lista de atributos solicitados.
- Se incluye SIEMPRE en el conjunto de atributos prohibidos de `PATCH /me`
  (`_ATRIBUTOS_SIEMPRE_PROHIBIDOS` en `app.routers.profile`): el propio directorio rechazaria
  cualquier intento de escritura sobre el de todos modos, pero se prohibe tambien en el propio
  codigo para devolver un 400 claro en lugar de un error LDAP confuso.
- Se devuelve formateado como `"dd/mm/aa hh:mm:ss"` (dia/mes/anyo de 2 cifras hora:minuto:segundo)
  en lugar del formato LDAP "generalized time" en crudo (por ejemplo `"20260805143012Z"`). El
  formateo lo hace `app.services.ldap_service._format_ldap_timestamp`, que acepta tanto un
  `datetime.datetime` ya parseado por `ldap3` (el caso habitual, gracias a que el `Server` se
  construye con `get_info=ALL`, lo que permite a `ldap3` reconocer la sintaxis "Generalized Time"
  del esquema) como la cadena en crudo, por si el servidor no expusiera esa informacion de
  esquema.

### Foto de perfil (`jpegPhoto`): atributo binario

`POST`/`GET /api/v1/auth/me/photo` gestionan `jpegPhoto` (esquema `inetOrgPerson`, RFC 2798), el
UNICO atributo binario que gestiona esta API. Algunas diferencias tecnicas relevantes frente al
resto de atributos:

- **Se solicita SOLO cuando se necesita**: a diferencia de los atributos "fijos"
  (`username`/`display_name`/`email`/`member_of`) y de `modifyTimestamp` (solicitados SIEMPRE en
  toda busqueda de usuario, ver arriba), `jpegPhoto` se solicita UNICAMENTE en
  `LdapService.get_user_photo`, a traves del nuevo parametro `extra_attributes` de
  `_search_user_entry`. Ninguna otra operacion (login, consulta de grupos, `GET /me`, etc.) paga
  el coste de transferir esta foto, potencialmente voluminosa, cuando no la necesita.
- **Se lee con `raw_values`, no con `values`**: `LdapService.get_user_photo` usa
  `entry["jpegPhoto"].raw_values` (los bytes SIN procesar, tal cual los devuelve el servidor) en
  lugar de `entry["jpegPhoto"].values` (que `ldap3` normalmente formatea segun el esquema del
  atributo). Para la sintaxis JPEG ambos deberian coincidir siempre que el `Server` conozca el
  esquema (`get_info=ALL`), pero `raw_values` no depende de esa deteccion: en un dato binario,
  una conversion incorrecta (por ejemplo, a texto) corromperia la imagen.
- **Se escribe con `MODIFY_REPLACE`, igual que los atributos de texto**: `LdapService.
  update_user_photo` sigue exactamente el mismo patron que `update_user_attributes` (bind como
  el propio usuario, `MODIFY_REPLACE` con el nuevo valor), solo que con un unico atributo y un
  valor `bytes` en lugar de `str`; `ldap3` no necesita ninguna indicacion adicional para enviar
  un valor binario tal cual por la red.
- **Validacion de contenido, no de LDAP**: el tamano maximo (`ldap.self_service_photo_max_size_kb`)
  y la comprobacion de cabecera JPEG se validan en el router (`app.routers.profile`), ANTES de
  invocar a `LdapService`, siguiendo el mismo reparto de responsabilidades que
  `update_user_attributes` (la validacion de que las claves estan permitidas tambien vive en el
  router, no en `LdapService`). Ver [SECURITY.md](SECURITY.md#foto-de-perfil-jpegphoto) para el
  detalle completo de estas validaciones.
- **Necesita su propia regla ACL de autoservicio, distinta de la de los atributos de texto**:
  `jpegPhoto` no forma parte de `ldap.self_service_editable_attributes`, asi que la regla ACL
  que ya cubra `mail`/`telephoneNumber`/etc. NO le aplica; sin una regla dedicada, `POST
  /me/photo` responde 403 (`insufficientAccessRights`) aunque `current_password` sea correcta.
  Ver ["insufficientAccessRights" (403)](#insufficientaccessrights-403-al-modificar-atributos-o-la-contrasena-propia)
  mas abajo para la regla LDIF concreta.

### Limite de los tests automatizados de este proyecto

Los tests automatizados de este proyecto (`tests/test_profile.py`, y la fixture
`mock_ldap_profile_self_service` de `tests/conftest.py`) mockean `LdapService.change_password`,
`LdapService.update_user_attributes` y `LdapService.update_user_photo` **a nivel de metodo de
`LdapService`**, no el protocolo LDAP en si: comprueban que el router traduce correctamente cada
excepcion en el codigo HTTP esperado, y que el cambio de contrasena invalida las sesiones, pero
no ejercitan la logica real de `ldap3` (construccion del pool, *bind* como usuario, la propia
operacion extendida RFC 3062, el *fallback* a `MODIFY_REPLACE`, ni la interpretacion de codigos
de resultado LDAP reales). La validacion completa de este flujo requiere probarlo contra un
servidor OpenLDAP real (o de pruebas) con las ACL de autoservicio efectivamente configuradas.

## Restablecimiento de contrasena por email: cuenta de servicio con permisos administrativos

`POST /api/v1/auth/password-reset/confirm` (ver `app.routers.password_reset` y
`LdapService.reset_password_as_service`) usa un patron de autorizacion DISTINTO de los tres
anteriores (`/login`, `/me`, `/password`): aqui el usuario, por definicion, NO tiene (o no
recuerda) su contrasena actual, asi que el patron de "*bind* como el propio usuario" no es
aplicable. La autorizacion para el cambio ya se ha verificado en una capa anterior (la validez
del token de un solo uso, comprobada por `PasswordResetService` ANTES de llegar a LDAP), y el
cambio en si se realiza con una cuenta de servicio con permiso de escritura ADMINISTRATIVO sobre
`userPassword` de OTROS usuarios -- un privilegio mucho mayor que el de la cuenta de busqueda
habitual (`bind_dn`, que solo necesita leer).

### `ldap.password_reset_bind_dn` / `password_reset_bind_password`

Por ese motivo se recomienda (checklist de seguridad del contrato de este flujo) usar una cuenta
de servicio DEDICADA y distinta de `bind_dn`, con el minimo privilegio necesario para esto. Si se
configuran `ldap.password_reset_bind_dn`/`password_reset_bind_password`, `LdapService` los usa
para el *bind* de escritura; si se dejan sin definir, se reutiliza `bind_dn`/`bind_password` (que
entonces debe tener tambien ese permiso ampliado). Ejemplo de ACL de OpenLDAP para una cuenta
dedicada (sustituya el DN por el real; ver tambien la seccion de ACL de autoservicio mas abajo
para el formato completo del LDIF):

```
access to attrs=userPassword
    by dn.exact="cn=svc-password-reset,ou=service-accounts,dc=midominio,dc=local" write
    by self write
    by anonymous auth
    by * none
```

### Busqueda por email: `LdapService.get_user_by_email`

`POST /api/v1/auth/password-reset/request` necesita localizar un usuario a partir de su email,
no de su nombre de usuario, asi que no puede reutilizar `user_search_filter` (parametrizado
especificamente para `{username}`). `get_user_by_email` construye en su lugar un filtro de
igualdad simple sobre el atributo configurado en `security.password_reset.email_attribute`
(tipicamente `mail`), bajo el mismo `user_search_base`. No hace falta normalizar
mayusculas/minusculas en el propio codigo: los atributos de tipo texto de los esquemas LDAP
estandar (incluido `mail`) usan por definicion una regla de comparacion `caseIgnoreMatch`/
`caseIgnoreIA5Match` (RFC 4519), asi que el propio servidor ya compara sin distinguirlas.

### Seguridad: escapado de filtros LDAP (inyeccion de filtros, RFC 4515)

Tanto `get_user_by_email` como la busqueda de usuario por nombre (`_search_user_entry`, usada por
`/login`, `/me`, `/password`, etc.) escapan el valor insertado en el filtro con
`ldap3.utils.conv.escape_filter_chars` antes de construir la cadena del filtro. Sin este
escapado, un valor que contuviera caracteres especiales de filtro LDAP (parentesis, asterisco,
barra invertida, byte NUL) podria alterar la estructura del propio filtro ("inyeccion de filtros
LDAP"), por ejemplo para hacer que la busqueda coincidiera con una entrada distinta de la
esperada. Esto aplica tanto al `username` de un login como al `email` de una solicitud de
restablecimiento: ambos son datos proporcionados directamente por el cliente de la API.

## Problemas conocidos / troubleshooting

Esta seccion recoge, con sintoma, causa y solucion, los problemas reales encontrados al conectar
este servicio contra un OpenLDAP en produccion (con replicacion entre varios nodos) durante la
puesta en marcha del autoservicio de perfil. Se documentan aunque alguno ya este corregido en el
codigo, porque explican el *porque* de ciertas decisiones de diseno y sirven de guia si se repite
un sintoma parecido tras un cambio futuro.

### "El servicio de autenticacion no esta disponible" (503) con causa "modifications require authentication"

**Sintoma:** `PATCH /api/v1/auth/me` (o `POST /api/v1/auth/password`) devuelve 503, y en
`logs/api.log` aparece una causa original como:

```
LdapConnectionError: El directorio LDAP rechazo la modificacion de atributos: modifications require authentication
```

pese a que el *bind* como el propio usuario parecia haberse completado con exito justo antes.

**Causa:** las conexiones de `LdapService` se creaban con `lazy=True` en `ldap3`. En ese modo,
`connection.bind()` puede devolver `True` de forma "optimista" (con `connection.result` todavia en
`None`) sin haber ejecutado realmente el *bind* en el servidor en ese instante exacto: la
operacion queda diferida hasta que una operacion posterior fuerza su ejecucion. Como
`_bind_as_user` comprueba el valor de retorno de `bind()` inmediatamente y lo trata como
definitivo, el `MODIFY` que se envia justo despues (para cambiar la contrasena o los atributos)
puede llegar al servidor antes de que el *bind* diferido se haya completado de verdad, y OpenLDAP
lo trata como si viniera de una conexion anonima. El mensaje "modifications require
authentication" es exactamente eso: una escritura evaluada sin autenticacion vigente.

**Como se diagnostico:** comparando, con la cuenta de servicio (segura, sin riesgo de modificar
nada), el resultado de `bind()` y `connection.result` en `lazy=True` frente a `lazy=False` contra
el servidor real: con `lazy=True`, `connection.result` quedaba en `None` justo despues del *bind*
exitoso; con `lazy=False`, contenia el diccionario de resultado completo (`{'result': 0, ...}`) de
inmediato.

**Solucion (ya aplicada en este proyecto):** `_build_connection()` crea las conexiones con
`lazy=False`, ya que el propio codigo controla manualmente el orden `open() -> start_tls() ->
bind()` y depende de que `bind()` sea sincrono. Adicionalmente, `_open_and_bind()` comprueba
tambien el valor de retorno de `start_tls()` (antes se ignoraba), lanzando `LDAPStartTLSError` si
el servidor rechaza la negociacion STARTTLS en lugar de continuar con una conexion en un estado de
cifrado incierto.

### `insufficientAccessRights` (403) al modificar atributos o la contrasena propia

**Sintoma:** `PATCH /api/v1/auth/me` o `POST /api/v1/auth/password` devuelven 403, con una causa
original como:

```
LdapPermissionError: El directorio LDAP rechazo la modificacion de atributos por permisos insuficientes: insufficientAccessRights
```

**Causa:** el *bind* como el propio usuario se completa correctamente (la identidad es valida),
pero el servidor OpenLDAP no tiene configurada ninguna regla de ACL que conceda a un usuario
permiso de **escritura sobre sus propios atributos**. Por diseno (ver mas arriba, "Autoservicio de
perfil"), esta API nunca usa la cuenta de servicio para escribir: son las ACL del propio
directorio las que autorizan o deniegan cada cambio, asi que sin una regla de autoservicio
explicita, cualquier intento de `PATCH /me` o `POST /password` sera rechazado
independientemente de que la contrasena actual proporcionada sea correcta.

**Solucion:** anadir una regla de ACL de autoservicio en el servidor OpenLDAP. Con configuracion
dinamica (`cn=config`, lo habitual en instalaciones modernas), un LDIF tipico es:

```ldif
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {2}to attrs=mail,telephoneNumber,mobile,description,givenName,sn,postalCode,postalAddress,preferredLanguage by self write by * read
```

aplicado con:

```bash
ldapmodify -Q -Y EXTERNAL -H ldapi:/// -f cambio.ldif
```

y verificado despues (sin modificar nada) con:

```bash
ldapsearch -Q -Y EXTERNAL -H ldapi:/// -b "cn=config" "(olcDatabase={1}mdb)" olcAccess
```

Puntos importantes:

- La lista de atributos del `attrs=` debe coincidir exactamente con
  `ldap.self_service_editable_attributes` en `config/config.yaml`.
- Para `userPassword` normalmente ya existe una regla por defecto en muchas instalaciones
  (`to attrs=userPassword by self write by anonymous auth by * none`); si no existe, hay que
  anadirla igual que la de arriba.
- **`jpegPhoto` (foto de perfil) necesita su PROPIA regla, separada de la anterior**: al ser un
  atributo binario con sus propios endpoints dedicados (`POST`/`GET /api/v1/auth/me/photo`, ver
  "Foto de perfil" mas arriba), deliberadamente NO forma parte de
  `ldap.self_service_editable_attributes` -- por lo que el punto anterior ("la lista debe
  coincidir con esa configuracion") NO aplica aqui, es facil pasarlo por alto y es, en la
  practica, el caso mas habitual de este error al desplegar la funcionalidad de foto de perfil
  por primera vez. La regla equivalente es:

  ```ldif
  dn: olcDatabase={1}mdb,cn=config
  changetype: modify
  add: olcAccess
  olcAccess: {2}to attrs=jpegPhoto by self write by * read
  ```

  El `by * read` es solo un ejemplo que replica el mismo criterio que el resto de atributos de
  autoservicio (cualquier *bind*, incluida la cuenta de servicio, puede leerla); si se prefiere
  restringir la lectura, la cuenta de servicio (`ldap.bind_dn`) necesita en cualquier caso
  permiso de lectura como minimo, ya que es la que usa `GET /api/v1/auth/me/photo`.
- **El orden de las reglas es critico.** OpenLDAP evalua las clausulas `to` en orden y aplica la
  **primera que hace match**; si ya existe una regla generica como `to * by * read` con un indice
  menor (por ejemplo `{2}` cuando la nueva se anade como `{3}`), esa regla generica "ganara" antes
  de llegar nunca a la de autoservicio. Al anadir la nueva regla con `add: olcAccess` y un indice
  explicito (`{2}` en el ejemplo), OpenLDAP inserta en esa posicion y renumera automaticamente las
  siguientes; hay que comprobar con el `ldapsearch` de arriba que el resultado final tiene el orden
  deseado (autoservicio especifico **antes** que cualquier catch-all generico).
- Un 403 aqui es un exito parcial, no un fallo: confirma que el *bind* y la conectividad funcionan
  correctamente, y que lo unico que falta es la propia autorizacion del directorio.

### `ldap_modify: Other (e.g., implementation specific) error (80)` / "expecting \<access\> got ..." al aplicar un LDIF

**Sintoma:** al ejecutar `ldapmodify` con una regla `olcAccess` repartida en varias lineas, el
servidor rechaza el cambio con un error de parseo de la propia ACL, mostrando un fragmento de
palabra cortado (por ejemplo `"rea"` en lugar de `"read"`).

**Causa:** LDIF (RFC 2849) permite partir un valor largo en varias lineas fisicas mediante
*line folding*: cada linea de continuacion debe empezar con **exactamente un espacio**, que se
descarta al reconstruir el valor completo (el resto de la linea se concatena directamente, sin
anadir ningun separador). Si al escribir o copiar/pegar el LDIF esa indentacion se altera (un
editor que recorta espacios al final de linea, un terminal que reajusta el ancho, etc.), el valor
reconstruido por el servidor queda corrupto a mitad de palabra, y el parser de ACL de `slapd`
falla exactamente en ese punto.

**Solucion:** escribir la regla `olcAccess` completa en **una sola linea fisica**, sin
continuacion, evitando por completo el *line folding*:

```ldif
dn: olcDatabase={1}mdb,cn=config
changetype: modify
add: olcAccess
olcAccess: {2}to attrs=mail,telephoneNumber,mobile,description,givenName,sn,postalCode,postalAddress,preferredLanguage by self write by * read
```

Si un editor especifico insiste en reformatear/envolver la linea, generar el fichero LDIF con un
script o con `printf`/`cat` en lugar de pegarlo directamente en un editor visual evita el
problema. Tras aplicar el cambio, `ldapsearch` puede mostrar el valor envuelto en varias lineas al
visualizarlo (por ejemplo partiendo `postalCode` en dos); eso es solo el formato de salida de
`ldapsearch` y no indica ningun problema, siempre que el valor reconstruido sea correcto.

### La ACL funciona en un servidor pero el fallo persiste (topologia con varios servidores replicados)

**Sintoma:** se aplica y se verifica correctamente la regla de ACL de autoservicio (incluso
comprobando, con `who_am_i()`, que el DN autenticado coincide exactamente con el DN de la entrada
que se intenta modificar), y aun asi `PATCH /me` sigue devolviendo `insufficientAccessRights` de
forma intermitente o persistente.

**Causa:** en una topologia con **varios servidores OpenLDAP replicados** (visible en `cn=config`
por la presencia de un *overlay* `syncprov`), la base de datos de configuracion (`cn=config`) de
cada nodo **no siempre se replica junto con la base de datos de contenido** (`olcDatabase={1}mdb`):
lo habitual es replicar solo los datos, no la configuracion del propio `slapd`. Si el LDIF de la
ACL se aplica unicamente en un nodo (via `ldapi:///`, que por definicion es local a ese servidor),
los demas nodos siguen aplicando su ACL antigua. Si `ldap.servers` en `config/config.yaml` apunta
a un nombre que en realidad resuelve a mas de un servidor fisico (un DNS con varios registros, un
balanceador, un *round-robin* de infraestructura), el comportamiento observado desde la API puede
parecer aleatorio: unas peticiones funcionan y otras no, segun a que nodo fisico se conecte cada
vez.

**Como se diagnostico:** ejecutando el mismo `ldapsearch` de verificacion de ACL directamente en
**cada** servidor fisico por separado (via `ldapi:///`, que obliga a estar conectado a ese nodo en
concreto), en lugar de confiar en una unica comprobacion contra el nombre DNS que usa la API.

**Solucion:**

1. Aplicar (o verificar) la misma regla de ACL en **todos** los nodos OpenLDAP de la topologia, no
   solo en el primero que se probo.
2. Si existe un mecanismo de replicacion de la propia configuracion (`cn=config` con su propio
   acuerdo `syncrepl`), revisar sus logs para descartar que este roto o desincronizado.
3. Declarar en `ldap.servers` (ver "Configuracion relevante" mas arriba) los hostnames o IPs
   **reales** de cada nodo, en lugar de un unico nombre que pueda ocultar varios servidores detras
   (un DNS round-robin, un balanceador, etc.). Esto tiene, ademas, la ventaja de que la propia API
   gestiona el pool con la estrategia elegida (`ACTIVE_PASSIVE` o `ROUND_ROBIN`) de forma explicita
   y observable, en lugar de depender de un mecanismo de resolucion de nombres opaco para la
   aplicacion.

### Tecnica general de diagnostico: comparar el DN de busqueda con `who_am_i()`

Cuando un `insufficientAccessRights` no se explica por una ACL claramente ausente, una
comprobacion util y **completamente segura** (no modifica nada) es comparar, byte a byte, el DN
que `LdapService` encuentra al buscar al usuario con la conexion de servicio frente al DN que el
propio servidor confirma como identidad autenticada tras el *bind* como ese usuario:

```python
# Con la conexion de servicio: buscar la entrada y anotar su entry_dn.
# Con una conexion NUEVA, bind como el usuario (solo bind, sin modificar nada):
whoami = connection.extend.standard.who_am_i()  # -> "dn:<DN autenticado>"
```

Si ambos valores no coinciden exactamente (diferencias de mayusculas/minusculas, espacios, o
normalizacion del DN), las reglas `by self` de la ACL nunca podran hacer *match*, por muy
correctamente que esten escritas. Esta comprobacion permite descartar (o confirmar) ese caso
concreto sin necesidad de arriesgarse a modificar una entrada real para probarlo.

### Nota sobre el registro de errores 5xx

El manejador generico de excepciones HTTP (`app.core.exceptions.http_exception_handler`) registra
en `logs/api.log`, para cualquier excepcion que tenga una causa encadenada (`raise X from exc`),
tanto el mensaje generico devuelto al cliente como el texto de la excepcion original de `ldap3`.
Esto fue clave para diagnosticar el problema de "modifications require authentication" descrito
arriba: el mensaje que ve el cliente es deliberadamente generico (para no filtrar detalles
internos del directorio), pero sin la causa original registrada en el log habria sido mucho mas
dificil distinguir un problema de conectividad real de uno de autenticacion diferida.
