# Seguridad

Resumen de las decisiones de seguridad adoptadas en el diseño de este servicio. Para el detalle
tecnico de cada mecanismo, ver tambien [LDAP.md](LDAP.md) (patron de doble *bind*) y
[DATABASE.md](DATABASE.md) (permisos del usuario de aplicacion).

## Ningun secreto se guarda en claro

Ni las **API keys**, ni los **tokens de sesion**, ni los **tokens de restablecimiento de
contrasena** se almacenan nunca en su valor en claro en base de datos:

- El secreto completo de una API key, el token de sesion, y el token de restablecimiento de
  contrasena se generan con `secrets.token_urlsafe` (fuente de aleatoriedad criptograficamente
  segura del sistema operativo, a diferencia del modulo `random` de proposito general) y se
  muestran al usuario/cliente **una unica vez**, en el momento de su creacion (el token de
  restablecimiento, dentro del enlace del correo).
- En base de datos solo se persiste su **HMAC-SHA256** (columnas `api_keys.key_hash`,
  `user_sessions.token_hash` y `password_reset_tokens.token_hash`), calculado con una clave
  secreta de la aplicacion (el "*pepper*", `security.secret_key`) que **nunca** se guarda en la
  base de datos, solo en la configuracion del proceso (inyectada via variable de entorno).
- Usar HMAC con *pepper* (en lugar de un hash sin clave como un SHA-256 simple) anade una capa
  extra de proteccion: aunque un atacante obtuviera una copia completa de la base de datos, no
  podria validar ni forzar por fuerza bruta esos hashes sin conocer tambien el *pepper*, que vive
  en un sitio distinto (la configuracion del proceso).
- La comparacion de un secreto recibido contra el hash almacenado se realiza siempre con
  `hmac.compare_digest` (tiempo constante), nunca con el operador `==` de Python, para evitar
  ataques de temporizacion (*timing attacks*) que podrian filtrar informacion sobre cuantos
  caracteres iniciales coinciden.

Si un secreto (API key o token de sesion) se pierde, la unica opcion es **revocarlo y generar uno
nuevo**: no existe ningun mecanismo para recuperar el valor en claro a partir de lo almacenado.

## Semillas TOTP: la UNICA excepcion CIFRADA (no hasheada) de este proyecto

Las semillas TOTP (`totp_seeds.secret_encrypted`, ver [DATABASE.md](DATABASE.md) y
[API.md](API.md#post-apiv1authtotpseeds)) rompen deliberadamente la regla anterior: no se
guardan como un hash irreversible, sino **cifradas** con `app.services.security.
encrypt_totp_secret` (Fernet: AES-128-CBC + HMAC-SHA256 autenticado, de la libreria
`cryptography`).

El motivo es estructural, no una relajacion del nivel de seguridad: verificar un codigo TOTP
exige poder recalcular `HMAC(semilla, contador_de_tiempo)` en cada intento, lo que requiere la
semilla en claro. Un hash (como `api_keys.key_hash`) solo permite COMPARAR, nunca RECUPERAR; para
TOTP eso no basta. La clave de cifrado se deriva del mismo *pepper* (`security.secret_key`) que
protege el resto de secretos de la aplicacion (via SHA-256, para obtener los 32 bytes que exige
Fernet), asi que sigue sin guardarse en ningun sitio de la base de datos: una copia de
`totp_seeds` sin el *pepper* no permite recuperar ninguna semilla utilizable, igual que una copia
de `api_keys`/`user_sessions` sin el *pepper* no permite forzar sus hashes.

Otras dos decisiones de diseño relevantes:

- **Un mismo codigo nunca se acepta dos veces** para la misma semilla (`TotpSeed.
  last_used_counter`), aunque siga dentro de su ventana de validez temporal: sin esta proteccion
  frente a reuso (*replay*), un codigo interceptado (por ejemplo, en un registro de acceso o por
  observacion directa) seguiria siendo valido durante los ~30-90 segundos restantes de su
  ventana.
- **El algoritmo HMAC (`SHA1`/`SHA256`/`SHA512`) se fija por semilla, no globalmente**, y queda
  registrado en la propia fila (`totp_seeds.algorithm`): `SHA1` (el valor por defecto,
  `security.totp.default_algorithm`) sigue siendo, con diferencia, el mas soportado por las
  aplicaciones autenticadoras habituales (Google Authenticator, Microsoft Authenticator, Authy),
  a pesar de que RFC 6238 permite los otros dos; permitir elegir por semilla evita imponer un
  algoritmo menos compatible a todos los usuarios solo por reforzar el de unos pocos que si
  necesiten (o cuya aplicacion autenticadora si soporte) `SHA256`/`SHA512`.

**Causa mas habitual de que la verificacion "no funcione" con `SHA256`/`SHA512`** (verificado
exhaustivamente que NO es un fallo de la implementacion: los codigos generados coinciden
exactamente con los vectores de prueba oficiales de RFC 6238 y con la libreria de referencia
`pyotp` para los tres algoritmos): `secret_base32` (el campo de `CreateTotpSeedResponse` pensado
para introducirse a mano) no lleva codificado el algoritmo, solo la propia semilla. Si el
usuario lo introduce manualmente en su aplicacion autenticadora en lugar de escanear un codigo
QR generado a partir de `otpauth_uri` (o de importar esa URI completa), la aplicacion asume
`SHA1` por defecto en su formulario de entrada manual -- el mismo secreto, pero calculado con un
algoritmo distinto al almacenado para esa semilla, produce codigos que nunca coincidiran con los
que espera el servidor. La solucion es siempre usar `otpauth_uri` (QR o import de URI) cuando se
elige un algoritmo distinto de `SHA1`; `POST /totp/seeds` ya incluye este mismo aviso en el
campo `message` de la respuesta cuando aplica.

### Envio por correo de una semilla (`POST /totp/seeds/{seed_id}/email`)

Pensado para justo despues de crear una semilla, como alternativa a depender unicamente de
haber escaneado el codigo QR en el momento. Varias decisiones de diseño, todas orientadas a que
este endpoint no se convierta en una via de exfiltracion:

- **El destinatario nunca es un valor de la peticion.** Siempre es la direccion de correo YA
  REGISTRADA en LDAP (atributo `mail`) del usuario autenticado, resuelta por el propio servidor
  (`LdapService.get_user`) -- exactamente igual que `POST /password-reset/request`. Aceptar una
  direccion en el cuerpo de la peticion abriria una via directa para que una sesion o API key
  comprometida (token robado, XSS...) exfiltrara el secreto de una semilla desechable a una
  direccion externa con solo haberla creado antes.
- **El correo nunca se construye a partir de lo que envia el cliente.** Como el secreto en claro
  ya no se conserva en el servidor tras la creacion de la semilla, el cliente debe reenviar en
  `otpauth_uri` el mismo valor que recibio de `POST /totp/seeds`, pero ese valor se usa
  UNICAMENTE para comprobar (`TotpService.verify_seed_secret_matches`, comparacion en tiempo
  constante con `hmac.compare_digest`) que corresponde realmente a la semilla `seed_id` -- es
  decir, que quien pide el envio realmente la vio en su momento, en lugar de aceptar sin mas
  prueba cualquier `seed_id` propio. El cuerpo del correo (descripcion, algoritmo, digitos,
  periodo, secreto Base32 y codigo QR) se reconstruye siempre desde los datos CANONICOS
  almacenados en el servidor.
- **El codigo QR se genera en el servidor** (`app.services.qrcode_util.generate_qr_png`, con la
  libreria `qrcode`) a partir de esa URI `otpauth://` reconstruida, y se embebe como imagen
  (`multipart/related`, referenciada con `cid:` desde el cuerpo HTML) en lugar de como adjunto
  suelto o como enlace en texto plano.
- **`description` (texto libre elegido por el usuario al crear la semilla) se escapa
  (`html.escape`) antes de insertarla en el cuerpo HTML del correo**, para no abrir una via de
  inyeccion HTML/*phishing* visual a traves de ese campo. Ademas, `CreateTotpSeedRequest`
  rechaza ya al crear la semilla cualquier descripcion con un salto de linea (ver mas abajo):
  sin esa validacion, `EmailMessage` (biblioteca estandar) habria rechazado igualmente la
  cabecera `Subject` resultante con un `ValueError` sin control -- una proteccion util per se
  contra inyeccion de cabeceras SMTP (por ejemplo, un `Bcc:` oculto), pero mejor detectada como
  un 422 claro al crear la semilla que como un 500 al intentar enviarla por correo despues.

## `access_token` (Bearer) y cookie de sesion: dos canales, un mismo identificador

`POST /login` entrega el token de sesion en claro por **dos canales distintos**: como cookie de
sesion (`Set-Cookie`) y tambien como el campo `access_token` en el cuerpo de la respuesta JSON
(`token_type: "bearer"`, pensado para la cabecera `Authorization: Bearer <access_token>`). A nivel
interno **no son dos secretos independientes**: son el mismo identificador de sesion, es decir,
corresponden a la misma fila de `user_sessions` y, por tanto, al mismo `token_hash` almacenado. La
unica diferencia es el canal de transporte usado para entregarlo al cliente: la cookie esta
pensada para navegadores (y puede marcarse `HttpOnly` para que JavaScript no pueda leerla), mientras
que el `access_token` en el cuerpo esta pensado para clientes API/programaticos y para el boton
"Authorize" de Swagger UI, que no gestionan cookies de la misma forma que un navegador.

Una consecuencia directa de que sean el mismo identificador: al invocar `POST /logoff`,
`SessionService.invalidate_all_user_sessions` marca como `active = False` el registro en base de
datos, no un canal de transporte concreto. Por tanto, tanto la cookie como cualquier
`access_token` que se hubiera copiado previamente quedan invalidados exactamente igual, de forma
simultanea: no existe ninguna forma de que un `access_token` "sobreviva" a un logoff aunque nunca
se haya usado la cookie asociada, ni viceversa.

## Cookies de sesion

Las cookies de sesion emitidas tras un login correcto se configuran, segun `api.session` (ver
[CONFIGURATION.md](CONFIGURATION.md)), con los siguientes atributos:

- **`HttpOnly`** (`cookie_httponly`): impide que JavaScript en el navegador pueda leer el valor de
  la cookie, mitigando el impacto de un ataque de tipo *cross-site scripting* (XSS) sobre el robo
  de sesiones.
- **`Secure`** (`cookie_secure`): impide que el navegador envie la cookie por una conexion HTTP
  sin cifrar. Debe estar activo (`true`) en cualquier entorno servido por HTTPS, es decir,
  siempre en produccion.
- **`SameSite`** (`cookie_samesite`, `lax` por defecto): limita el envio de la cookie en
  peticiones iniciadas desde otros sitios, mitigando ataques de tipo *cross-site request forgery*
  (CSRF).

Ademas, el estado de la sesion (usuario, caducidad, actividad, IP, *user agent*) se guarda
**en el servidor** (tabla `user_sessions`), no en un token autocontenido firmado del lado del
cliente (como una JWT). Esto permite invalidar sesiones de forma inmediata y centralizada, algo
que un esquema puramente sin estado en servidor no permite sin mecanismos adicionales de lista de
revocacion.

## `current_password` obligatoria en el autoservicio de perfil (defensa en profundidad)

`PATCH /api/v1/auth/me` (modificar atributos propios), `POST /api/v1/auth/me/photo` (subir la
foto de perfil) y `POST /api/v1/auth/password` (cambiar la propia contrasena) exigen los tres,
en el cuerpo de la peticion (como campo `Form` en el caso de `/me/photo`, que usa
`multipart/form-data` en lugar de JSON), la contrasena LDAP actual del usuario
(`current_password`) -- **ademas** de la autenticacion HTTP habitual (cookie de sesion,
bearer o `X-API-Key`) resuelta por `Depends(get_current_user)`. Esto es deliberado y es
independiente de que la peticion ya llegue autenticada: es una capa de **defensa en profundidad**
frente al escenario en el que una sesion o una API key han sido robadas (por ejemplo, por un XSS
que roba la cookie a pesar de `HttpOnly`, o por una API key filtrada en un repositorio o en un
log). Sin esta exigencia adicional, quien robara cualquiera de esas dos credenciales podria
cambiar la contrasena de la victima (bloqueandola fuera de su propia cuenta), modificar sus datos
de perfil o reemplazar su foto sin conocer nada mas que la sesion o la API key robadas. Al exigir
tambien la contrasena LDAP actual, un atacante que solo dispone de la sesion o la API key (pero no
de la contrasena) no puede completar ninguna de las tres operaciones: `LdapService` usa esa
contrasena para abrir una conexion LDAP nueva haciendo *bind* como el propio usuario (nunca con
la cuenta de servicio) antes
de modificar nada, de forma que son las ACL de autoservicio del propio directorio las que en
ultima instancia autorizan o rechazan el cambio (ver [LDAP.md](LDAP.md) para el detalle tecnico
del patron RFC 3062 con *fallback*).

Una consecuencia directa de `POST /api/v1/auth/password`: si el cambio de contrasena tiene exito,
se invalidan **todas** las sesiones activas del usuario (`SessionService.invalidate_all_user_sessions`,
igual que `/logoff`) y se borra la cookie de sesion de la propia respuesta, forzando a
reautenticarse en todas partes con la contrasena nueva. Sin embargo, las **API keys existentes NO
se revocan** al cambiar la contrasena: son credenciales independientes de la contrasena LDAP **por
diseño** (ver mas arriba, "Ningun secreto se guarda en claro"), precisamente para que una
integracion automatizada (un script, una tarea programada) que use una API key no deje de
funcionar cada vez que el usuario propietario cambia su contrasena LDAP por motivos ajenos a esa
integracion. Si se sospecha que una API key concreta esta comprometida, debe revocarse
explicitamente con `DELETE /api/v1/auth/apikeys/{key_id}`; cambiar la contrasena no es un
sustituto de esa revocacion.

## Foto de perfil (`jpegPhoto`)

`POST /api/v1/auth/me/photo` (subir/reemplazar) y `GET /api/v1/auth/me/photo` (consultar,
pensado para usarse tal cual como `src` de una etiqueta `<img>`) gestionan el atributo LDAP
binario `jpegPhoto`. Algunas decisiones de diseño especificas de este par de endpoints:

- **Atributo excluido de la lista generica de autoservicio**: `jpegPhoto` no puede incluirse en
  `ldap.self_service_editable_attributes` (`app.config.PROHIBITED_SELF_SERVICE_ATTRIBUTES` lo
  rechaza ya al cargar la configuracion, ver [LDAP.md](LDAP.md)). El mecanismo generico de
  `PATCH`/`GET /me` esta pensado para valores de texto; mezclar un valor binario alli obligaria a
  codificarlo (por ejemplo en base64) dentro de un JSON, y a que `GET /me` transfiriera esa foto,
  potencialmente voluminosa, en CADA consulta de perfil, incluso cuando el cliente solo necesita
  los atributos de texto.
- **Validacion del fichero subido, no solo del `Content-Type` declarado**: `POST /me/photo`
  comprueba que el fichero no este vacio, que no supere `ldap.self_service_photo_max_size_kb`
  (200 KB por defecto) y que su contenido empiece por la cabecera JPEG/JFIF (`\xFF\xD8\xFF`),
  sin confiar en el `Content-Type` que declare el cliente (un campo que cualquiera puede
  falsificar). No se decodifica la imagen (evitando anadir una dependencia de imagenes, por
  ejemplo Pillow, para una unica comprobacion): es una defensa contra ficheros claramente no
  validos, no una garantia de que el JPEG sea estructuralmente correcto en todos sus detalles.
- **No se elimina la metadata EXIF**: a diferencia de muchos servicios de fotos de perfil
  publicos, esta API almacena el fichero JPEG tal cual lo recibe, sin re-codificarlo ni despojarlo
  de su metadata EXIF (que puede incluir, entre otros datos, coordenadas GPS de donde se tomo la
  foto). Quien integre un cliente contra este endpoint deberia considerar eliminar esa metadata
  en el propio cliente antes de subir la imagen si le preocupa esa exposicion.
- **`GET /me/photo` no se audita**: a diferencia del resto de endpoints de este router, la
  consulta de la foto no genera una entrada en `audit_log`. Se solicita con mucha frecuencia
  (cada vez que un cliente web renderiza un `<img>`) y no revela ninguna informacion sensible
  nueva mas alla de lo que ya implica estar autenticado, asi que auditar cada peticion aportaria
  poco valor a cambio de mucho ruido. La escritura (`POST /me/photo`) SI se audita
  (`PROFILE_PHOTO_UPDATED`), igual que el resto de operaciones que modifican algo.
- **Limitacion de `<img src="...">` con autenticacion Bearer/API key**: una etiqueta `<img>`
  reenvia automaticamente las cookies del navegador (incluida la de sesion), pero no puede
  adjuntar una cabecera `Authorization` personalizada. Un cliente que autentique exclusivamente
  con Bearer o `X-API-Key` (sin cookie de sesion) no puede usar `GET /me/photo` directamente como
  `src` de un `<img>`; debe obtener la imagen con una peticion propia (por ejemplo `fetch`, con la
  cabecera correspondiente) y construir una URL `blob:` para el `<img>`. No es una limitacion de
  la API, sino del propio mecanismo de `<img>` del navegador.

## Restablecimiento de contrasena por email

`POST /api/v1/auth/password-reset/request` + `POST /api/v1/auth/password-reset/confirm` (ver
[LDAP.md](LDAP.md) para el detalle tecnico del cambio de contrasena con cuenta de servicio) son
los dos UNICOS endpoints publicos (sin autenticacion) de toda la API. Decisiones de seguridad
especificas de este flujo:

- **Proteccion contra enumeracion de usuarios**: `POST .../request` responde **siempre** `202`
  con exactamente el mismo mensaje, exista o no el email en LDAP, y se haya superado o no el
  limite de solicitudes. No hay ningun `404` para "email no encontrado", ni ninguna otra
  diferencia observable (codigo, cuerpo) entre esos casos. Ver tambien la nota de *timing* mas
  abajo.
- **Entropia y ciclo de vida del token**: generado con `secrets.token_urlsafe` (384 bits, por
  encima del minimo de 256 bits), de un **solo uso** (`password_reset_tokens.used`) y con una
  vigencia corta (`security.password_reset.token_ttl_minutes`, 30 minutos por defecto). El token
  se marca como usado **inmediatamente** al validarlo, ANTES de intentar el cambio en LDAP: si
  ese cambio fallara por cualquier motivo, el token queda igualmente invalidado (mejor pedir un
  enlace nuevo que permitir reintentos con el mismo).
- **Limitacion de tasa (*rate limiting*)**: por email (`rate_limit_per_email`) y por IP de origen
  (`rate_limit_per_ip`), cada uno dentro de `rate_limit_window_minutes`. El limite por IP se
  aplica incluso contra emails inexistentes (se registra una entrada de auditoria
  `PASSWORD_RESET_REQUESTED` en todos los casos, exista o no el email, precisamente para que ese
  contador funcione tambien frente a intentos de enumeracion con emails inventados). Al
  superarse cualquiera de los dos limites, la respuesta sigue siendo la misma 202 generica; solo
  se deja de enviar el correo.
- **Envio del correo en segundo plano (*timing attacks*)**: el correo se envia despues de
  responder (`BackgroundTasks`). Hasta la 1.8.0 se enviaba antes, de forma sincrona: con un
  email existente la respuesta tardaba cientos de milisegundos mas (negociacion SMTP) y, si el
  SMTP fallaba, se respondia `503` en lugar de `202`, de modo que por tiempo o por codigo se podia
  saber si un email estaba registrado. Ahora la respuesta es siempre `202` y el resultado del
  envio (exito o fallo, con el motivo) queda en la auditoria (`PASSWORD_RESET_REQUESTED`) y, si
  falla, tambien en el log de la aplicacion. La contrapartida: quien solicita el
  restablecimiento ya no recibe un `503` si el SMTP esta caido; ese fallo hay que vigilarlo en el
  log o la auditoria. Queda una diferencia residual de pocos milisegundos (consultas a la base de
  datos y creacion del token cuando el email existe).
- **Un unico codigo 400 en `/confirm`**: para "token invalido", "token caducado", "token ya
  usado", "la confirmacion de contrasena no coincide" y "LDAP rechaza la nueva contrasena por su
  politica o por permisos insuficientes" -- deliberadamente sin distinguirlos entre si, para no
  dar pistas a quien intente adivinar o reutilizar tokens ajenos.
- **Cuenta de servicio con permisos administrativos**: a diferencia de `PATCH /me`/
  `POST /password` (que hacen *bind* como el propio usuario, delegando la autorizacion en sus
  ACL de autoservicio), este flujo usa una cuenta de servicio con permiso de escritura
  ADMINISTRATIVO sobre `userPassword` de terceros (`ldap.password_reset_bind_dn`, idealmente
  DEDICADA y distinta de `bind_dn`, con el minimo privilegio necesario para esto). La
  autorizacion real reside en la validez del token, comprobada ANTES de llegar a LDAP.
- **Invalidacion de sesiones, no de API keys**: igual que en `POST /password`, un reseteo exitoso
  invalida todas las sesiones activas del usuario (un reseteo por perdida de contrasena es un
  escenario de recuperacion de cuenta: cualquier sesion previa podria estar comprometida), pero
  **no** revoca sus API keys existentes, por el mismo razonamiento de independencia de
  credenciales explicado mas arriba.

## Limite de intentos de autenticacion

`security.auth_rate_limit` (`app.services.rate_limit_service`) limita los intentos de adivinar
una credencial. Por defecto, tras **3 intentos fallidos de un usuario en 60 segundos** se
bloquean los siguientes durante **60 segundos** (respuesta `429 Too Many Requests` con cabecera
`Retry-After`); pasado el bloqueo se vuelve a disponer de todos los intentos. El contador por IP
tiene su propio limite, **30** por defecto. Todos los valores (`enabled`, `max_attempts`,
`ip_max_attempts`, `lockout_seconds`) son configurables en `config.yaml` o con las variables
`AUTH_RATE_LIMIT_*` (ver [CONFIGURATION.md](CONFIGURATION.md)).

| Contador          | Endpoints                                                                                     |
|-------------------|------------------------------------------------------------------------------------------------|
| Por usuario       | `POST /login` con contrasena y la `current_password` de `PATCH /me`, `POST /me/photo` y `POST /password` (todos adivinan el mismo secreto). |
| Por IP de origen  | `POST /login` (con contrasena o con API key), con su propio limite (`ip_max_attempts`, 30): frena el *password spraying* contra muchos usuarios. Es mas alto que el de usuario porque una IP puede agrupar a muchas personas (NAT, proxy): con un limite de 3, tres errores de tecleo de personas distintas dejarian sin login a todos los que comparten esa IP. |
| Por usuario (TOTP)| `POST /totp/verify`: sin limite, un codigo de 6 digitos (ventana de +-1 paso, hasta 10 semillas) se acertaba por fuerza bruta en unas decenas de miles de peticiones. |

Detalles de diseno:

- **Reserva atomica.** Cada intento se reserva en la base de datos *antes* de comprobar la
  credencial (`attempts = attempts + 1 ... WHERE attempts < max_attempts`). Si solo se contasen
  los fallos ya ocurridos, cien peticiones simultaneas pasarian todas la comprobacion antes de
  registrarse el primero. Al estar en la base de datos (tabla `auth_rate_limits`), el limite es
  comun a todos los workers y replicas.
- **Exito.** Reinicia el contador del usuario. En el de IP solo devuelve el intento reservado:
  los logins correctos no consumen intentos de la IP, pero un atacante tampoco puede "limpiar"
  su IP intercalando un login propio valido.
- Las filas se actualizan siempre en el mismo orden, para que peticiones simultaneas no puedan
  provocar un *deadlock* en MariaDB/PostgreSQL.
- **Errores ajenos a la credencial** (LDAP no disponible, 503) no cuentan como intento.
- El usuario se normaliza (minusculas) para el contador: variar las mayusculas no da mas
  intentos. Las direcciones IPv6 se cuentan por su red /64 (un mismo cliente suele disponer de
  un /64 completo y podria cambiar de direccion en cada intento).
- Cada bloqueo se registra en la auditoria (`AUTH_RATE_LIMITED`).
- El contador por IP depende de `api.trusted_proxies` (ver "Proxies de confianza").
- **Bloqueo progresivo (opcional, `progressive_lockout`, desactivado por defecto).** Con los
  valores por defecto se pueden seguir probando unos 3 intentos por minuto indefinidamente (unos
  4.300 al dia por usuario); en TOTP, con varias semillas, eso basta para acertar un codigo en
  pocos dias. Activandolo, cada bloqueo seguido de una misma clave dura el doble que el anterior
  (60 s, 120 s, 240 s...) hasta `max_lockout_seconds` (1 hora por defecto), lo que reduce esa
  cifra a unas decenas de intentos al dia. La serie se reinicia con una autenticacion correcta
  del usuario (en la IP no, para que un atacante no pueda reiniciarla con un login propio) o
  tras 24 horas sin bloqueos. Se guarda en la tabla `auth_rate_limit_lockouts`.
- **Contrapartida conocida:** un tercero puede bloquear temporalmente a un usuario fallando a
  proposito su contrasena (con el bloqueo progresivo, durante mas tiempo). Es inherente a cualquier limite por usuario; por eso el bloqueo es
  corto y configurable.

## Revocacion de API keys y de sesiones

- Una API key puede **revocarse** en cualquier momento (`DELETE /api/v1/auth/apikeys/{key_id}`),
  marcando la fila correspondiente como `revoked = true` y registrando `revoked_at`. Una vez
  revocada, deja de ser valida de forma inmediata, aunque no haya caducado todavia.
- La revocacion de una API key comprueba explicitamente que la clave pertenezca al usuario
  autenticado que solicita la operacion (ademas de buscar por `key_id`), para evitar un fallo de
  control de acceso de tipo *IDOR* (*Insecure Direct Object Reference*): sin esa comprobacion,
  cualquier usuario que conociera o adivinara el `key_id` de otro podria revocarle su clave.
- Una sesion puede invalidarse individualmente (logoff, `active = false`) o en bloque para todas
  las sesiones de un usuario (`SessionService.invalidate_all_user_sessions`), pensado para
  escenarios de "cerrar sesion en todos los dispositivos".
- Una sesion creada haciendo `POST /login` **con una API key** queda enlazada a esa clave (tabla
  `api_key_sessions`) y hereda sus limites: no puede generar API keys (`CurrentUser.credential`
  es `"api_key"`, no `"password"`) y deja de ser valida en cuanto la clave se revoca o caduca. Sin
  esto, una clave filtrada podria canjearse por una sesion, generar claves nuevas con ella y
  conservar el acceso aunque se revocase la original.
- El **restablecimiento de contrasena** (`POST /password-reset/confirm`) cierra todas las sesiones
  del usuario y revoca todas sus API keys (`ApiKeyService.revoke_all_user_api_keys`): es el flujo
  de recuperacion de una cuenta posiblemente comprometida, y una clave creada con la contrasena
  comprometida seguiria dando acceso. El **cambio** de contrasena (`POST /password`, con la
  contrasena actual) solo cierra las sesiones y mantiene las API keys.
- Tanto las API keys como las sesiones tienen ademas una **caducidad temporal** (`expires_at`)
  independiente de la revocacion manual: pasado ese instante dejan de ser validas aunque nadie las
  haya revocado explicitamente.

## Filtrado de IPs de origen

El middleware `app.middleware.ip_filter.IPFilterMiddleware` comprueba la IP de origen de cada
peticion (`request.client.host`) contra la lista blanca configurada en `api.allowed_ips` (IPs
individuales o redes CIDR, usando el modulo estandar `ipaddress`). Si la lista no esta vacia y la
IP no esta incluida en ella, la peticion se rechaza con `403 Forbidden` antes de llegar a
cualquier router. Una lista vacia (o ausente) deshabilita el filtrado, lo cual es aceptable en
desarrollo pero **no se recomienda en produccion**.

Deliberadamente, este filtro usa SIEMPRE `request.client.host` (la IP de la conexion TCP
directa) y nunca `X-Forwarded-For`/`X-Real-IP`: es una lista de control de acceso, y confiar en
una cabecera que cualquier cliente puede rellenar arbitrariamente permitiria eludir el filtro
por completo simplemente enviando una IP permitida en esa cabecera. Si la aplicacion se
despliega detras de un proxy inverso (ver mas abajo), `api.allowed_ips` debe listar la IP de ESE
proxy, no la de los clientes finales.

### IP "real" en el log de la aplicacion y en la auditoria (`audit_log`)

A diferencia del filtro anterior, tanto el log de texto de la aplicacion (ver mas abajo, "Formato
uniforme del log de texto") como el campo `audit_log.ip_address` (ver
`app.services.audit_service.log_action`, invocado desde cada router con
`app.dependencies.get_client_ip`) SI tienen en cuenta las cabeceras `X-Forwarded-For` y
`X-Real-IP` cuando estan presentes, con la conexion TCP directa como ultimo recurso (ver
`app.core.client_ip` para la implementacion completa). El objetivo aqui es distinto: no es
decidir si se permite o rechaza la peticion (donde una cabecera falsificable seria peligrosa),
sino que un registro de auditoria refleje, siempre que sea posible, quien es realmente el
cliente detras de un proxy inverso -- que de otro modo apareceria siempre como el propio proxy en
todos los registros, haciendo inutil la auditoria por IP.

### Proxies de confianza (`api.trusted_proxies`)

Esa misma IP "real" se usa tambien para el limite de solicitudes de restablecimiento de
contrasena por IP y para el limite de intentos de login por IP (ver "Limite de intentos de
autenticacion"). Si cualquier cliente pudiera elegirla enviando `X-Forwarded-For`, podria falsear
la auditoria y saltarse esos limites rotando el valor de la cabecera en cada peticion.

`api.trusted_proxies` (variable `API_TRUSTED_PROXIES`) indica de que conexiones se aceptan esas
cabeceras:

- `["*"]` (valor por defecto, comportamiento de versiones anteriores): de cualquiera, y se usa la
  primera IP de `X-Forwarded-For`. Solo es seguro si se cumplen **las dos** condiciones: la API
  no es accesible sin pasar por el proxy inverso (por ejemplo, publicando el puerto solo en
  `127.0.0.1` o en una red interna) **y** el proxy sobrescribe la cabecera en lugar de anadir a
  lo que envia el cliente. En nginx, `proxy_set_header X-Forwarded-For $remote_addr;` la
  sobrescribe; el habitual `$proxy_add_x_forwarded_for` **anade**, y entonces el cliente elige
  la IP que se usa. Por eso se recomienda la lista de proxies.
- Lista de IPs/redes CIDR (recomendado: la IP del proxy inverso): solo si la conexion TCP viene
  de una de ellas. En ese caso `X-Forwarded-For` se recorre de **derecha a izquierda** (cada
  proxy anade al final la IP de quien le conecto) saltando los proxies de confianza, y se usa la
  primera IP que no lo es: lo que un cliente anteponga en la cabecera se ignora.
- `[]` o `"none"`: nunca; se usa siempre la IP de la conexion TCP.

En todos los casos, un valor de la cabecera que no sea una IP valida se descarta (antes podia
llegar texto arbitrario a `audit_log.ip_address` y provocar un error de base de datos).

Concretamente, la columna "ip" del log de texto (pero no `audit_log.ip_address`, que es un unico
campo) muestra AMBAS IPs cuando difieren: la de la conexion directa (tipicamente la del proxy) y
la "real" resuelta por cabecera, por ejemplo `"10.0.0.1 (IP real segun X-Forwarded-For/X-Real-IP:
203.0.113.5)"`. Esto permite detectar tambien el caso contrario y potencialmente sospechoso: una
peticion que NO llega a traves del proxy esperado pero que igualmente incluye esas cabeceras
(falsificadas por el propio cliente), ya que la IP directa no coincidiria con la IP conocida del
proxy inverso configurado.

### Formato uniforme del log de texto (columnas, incluidos IP y puertos)

Toda linea del log de texto de la aplicacion (`app.core.logging_config`) sigue siempre las
mismas columnas, en el mismo orden, separadas por `" | "`:

```
<fecha y hora> | <nivel> | <ip> | <puerto origen> | <puerto destino> | <modulo> | <mensaje>
```

Por ejemplo:

```
2026-08-10 08:50:31 | INFO     | 203.0.113.5 | 54321 | 8000 | app.access | GET /api/v1/auth/me/photo -> 200
2026-08-10 08:50:31 | INFO     |             |       |      | sqlalchemy.engine.Engine | COMMIT
```

Varias garantias hacen que esto sea cierto SIEMPRE, sin excepciones -- incluyendo las lineas que
genera `uvicorn`, el servidor ASGI, no solo las de la propia aplicacion -- para que el fichero se
pueda procesar linea a linea (`grep`, un agregador de logs, etc.) sin sorpresas:

- **Las columnas "ip", "puerto origen" y "puerto destino" estan presentes en todas las
  lineas, incluso cuando estan vacias.** No se omiten, ni se rellenan con `"None"` ni ningun
  otro valor de repuesto, cuando el registro no esta asociado a ninguna peticion HTTP en curso
  (por ejemplo, el mensaje de arranque de la aplicacion, o cualquier tarea que no se ejecute
  dentro de una peticion). Las rellena `app.core.client_ip.RequestIpFilter` a partir de varias
  `contextvars.ContextVar` que `app.middleware.request_context.RequestContextMiddleware` fija
  al principio de cada peticion -- por eso funciona incluso para loggers que nunca reciben el
  objeto `Request` de FastAPI, como `sqlalchemy.engine` (el eco de SQL en modo DEBUG, ver mas
  arriba, tambien queda etiquetado con la IP/puertos de la peticion que disparo esa consulta) o
  cualquier `logger.info`/`logger.warning` de un servicio interno. "Puerto origen" es el puerto
  efimero desde el que el cliente (o, detras de un proxy inverso, el propio proxy) abrio la
  conexion TCP; "puerto destino" es el puerto en el que este proceso acepto esa conexion
  (`api.port`, normalmente constante durante toda la vida del proceso, pero leido del propio
  ASGI *scope* de cada peticion, no de la configuracion, para reflejar fielmente lo ocurrido a
  nivel de red). A diferencia de la IP, no existe una cabecera equivalente a `X-Forwarded-For`
  para el puerto, asi que "puerto origen" no tiene una version "real" alternativa que resolver
  cuando hay un proxy por delante: siempre es el de la conexion TCP directa.
- **La columna "modulo" (`%(name)s`, el nombre del logger de origen) esta presente siempre**:
  todo `logging.Logger` tiene un nombre por definicion, asi que nunca queda vacia.
- **Cada registro de log ocupa siempre una unica linea fisica del fichero**, aunque el mensaje
  original contenga saltos de linea (el caso mas habitual: una instruccion SQL de varias lineas
  ecoada por SQLAlchemy). `app.core.logging_config._SingleLineFormatter` sustituye cualquier
  salto de linea por la secuencia literal de dos caracteres `\n` (una barra invertida seguida de
  una "n", no un salto de linea real) en el texto YA formateado, en lugar de dejar que esas
  lineas de continuacion aparezcan sueltas, sin ninguna de las columnas anteriores.
- **El access log de `uvicorn` (una linea por peticion, del tipo
  `INFO:     172.18.0.1:60064 - "GET ... HTTP/1.1" 200 OK`, con SU PROPIO formato, ajeno por
  completo a las columnas anteriores) se desactiva explicitamente** con la opcion
  `--no-access-log` (ver `Dockerfile` y `scripts/run_dev.sh`), y se sustituye por uno propio
  generado por `RequestContextMiddleware` (logger `app.access`): una linea por peticion, con el
  mismo formato que el resto del log, method+ruta+codigo de estado como mensaje (por ejemplo,
  `GET /api/v1/auth/me/photo -> 200`) y la IP ya en su propia columna en lugar de dentro del
  mensaje.
- **El resto de mensajes propios de `uvicorn`** (arranque, parada...) que no sean el access log
  **se redirigen** hacia los mismos manejadores que el resto de la aplicacion
  (`app.core.logging_config._redirect_uvicorn_logging`), en lugar de usar los suyos propios.
  Para que esto cubra tambien los *primerisimos* mensajes de arranque (`uvicorn` los emite antes
  de que FastAPI dispare su propio evento "startup"), `app.main` invoca
  `app.core.logging_config.setup_logging` ya al importarse el modulo, no dentro de ese evento.

## Ejecucion detras de un proxy reverso, con TLS terminado ahi

El servicio esta pensado para ejecutarse siempre detras de un **proxy reverso** (nginx, traefik o
equivalente) en produccion. Es responsabilidad del proxy reverso:

- **Terminar TLS**: gestionar el certificado HTTPS y descifrar el trafico entrante; la API
  atiende peticiones HTTP en una red interna/privada, nunca expuesta directamente a Internet.
- Reenviar de forma fiable la IP real del cliente mediante la cabecera `X-Forwarded-For` o
  `X-Real-IP`, para que el log de la aplicacion y `audit_log.ip_address` puedan mostrarla (ver
  "IP real en el log de la aplicacion y en la auditoria" mas arriba). **Esto NO afecta al
  filtrado de `api.allowed_ips`**, que deliberadamente sigue operando siempre sobre la IP de la
  conexion TCP directa (la del propio proxy): si se necesita restringir el acceso por la IP del
  cliente final, esa restriccion debe aplicarla el propio proxy reverso, no `api.allowed_ips`.

### `uvicorn --forwarded-allow-ips=`: quien interpreta `X-Forwarded-For`

Por defecto, `uvicorn` (no la propia aplicacion) ya confia en la cabecera `X-Forwarded-For`
cuando la conexion TCP directa viene de `127.0.0.1`, y en ese caso REESCRIBE el `client` de la
peticion con el valor de esa cabecera -- con el puerto puesto a `0`, ya que la cabecera no lo
incluye -- ANTES de que la aplicacion vea la peticion. Si un proxy reverso se ejecuta en el
MISMO host que `uvicorn` (conectando por tanto via `127.0.0.1`, un patron muy habitual), esto
interferiria con la resolucion propia de `app.core.client_ip` (pensada para aplicarse dentro de
la propia aplicacion, con su propia logica documentada mas arriba) y dejaria siempre a `0` la
columna "puerto origen" del log. Por eso todos los puntos de arranque de este proyecto
(`Dockerfile`, `scripts/run_dev.sh`, ver [INSTALL.md](INSTALL.md)) pasan
`--forwarded-allow-ips=` (vacio): asi `uvicorn` no reescribe nunca el `client`, y
`app.core.client_ip` es la UNICA capa que interpreta `X-Forwarded-For`/`X-Real-IP`.

## Conexiones salientes (LDAP y SMTP): validacion del certificado del servidor

Las conexiones de la API hacia el directorio LDAP (LDAPS o STARTTLS) y hacia el relay SMTP
(STARTTLS) transportan secretos: la contrasena de la cuenta de servicio y las de los usuarios en
cada *bind*, la contrasena SMTP, los enlaces de restablecimiento de contrasena y las semillas
TOTP enviadas por correo. Ni `ldap3` ni `smtplib` verifican por defecto el certificado del
servidor (cifran, pero aceptan cualquiera), de modo que quien se interpusiera en la red podria
descifrarlo todo presentando un certificado propio.

`ldap.verify_certificate` / `smtp.verify_certificate` deciden si se exige un certificado valido
(cadena de confianza + nombre de host, `app.core.tls`). Por defecto son `false`, para que una
instalacion existente no deje de funcionar al actualizar; mientras lo esten, la aplicacion lo
avisa en el log al arrancar. **Se recomienda activarlos.** Con la validacion activa se confia en
las CAs publicas del sistema; para una PKI interna, `ldap.ca_certs_file` / `smtp.ca_certs_file`
indican un fichero PEM con las CAs en las que confiar (y entonces solo en ellas). En ambos casos
SMTP exige como minimo TLS 1.2 (`app.core.tls`); en LDAP lo fija el contexto TLS por defecto de
Python, que en la imagen Docker (Python oficial) tambien exige TLS 1.2, y fuera de Docker depende
de como este compilado Python. Ver [LDAP.md](LDAP.md#validacion-del-certificado-del-servidor).

## Rotacion de secretos

Se recomienda rotar periodicamente, y siempre ante cualquier sospecha de compromiso:

- **`bind_password`** (contrasena de la cuenta de servicio LDAP): su exposicion permitiria a un
  atacante buscar cualquier entrada del directorio (aunque no autenticarse como un usuario
  concreto, gracias al patron de doble *bind*, ver [LDAP.md](LDAP.md)).
- **`password_reset_bind_password`**, si se ha configurado una cuenta dedicada para
  restablecimientos: su exposicion es mas grave que la de `bind_password`, ya que permite
  escribir directamente `userPassword` de cualquier usuario del directorio (ver
  [LDAP.md](LDAP.md)).
- **`secret_key`** (`API_SECRET_KEY`, el *pepper* de la aplicacion): rotarlo invalida de golpe
  **todas** las API keys y sesiones existentes (sus hashes almacenados dejan de poder verificarse
  con el nuevo *pepper*), por lo que debe hacerse de forma planificada, avisando a los usuarios de
  que deberan volver a autenticarse y regenerar sus API keys.

## Logging en modo DEBUG: redaccion de secretos

Con `api.logging.level: DEBUG` (ver [CONFIGURATION.md](CONFIGURATION.md)), la aplicacion registra
deliberadamente mucha mas informacion de la habitual, pensada para diagnosticar problemas
concretos (por que no llega un correo, por que falla una consulta) sin tener que instrumentar el
codigo ni inspeccionar el trafico de red:

- **Consultas SQL**: se activa el eco de SQLAlchemy (`sqlalchemy.engine`), que registra tanto la
  instruccion SQL compilada como sus parametros bind. Por defecto (fuera de DEBUG) este logger
  permanece en `WARNING`, el mismo nivel que fija el propio paquete `sqlalchemy` al importarse, y
  el eco no se activa nunca -- ver `app.core.logging_config._configure_sqlalchemy_echo`.
- **Negociacion SMTP**: `EmailService` (usado unicamente para el correo de restablecimiento de
  contrasena) registra paso a paso la conexion, el `EHLO`, el `STARTTLS` y las respuestas del
  servidor, a traves de una subclase de `smtplib.SMTP` (`_LoggingSMTP`) que redirige la traza de
  depuracion del protocolo al logger de la aplicacion en lugar de la salida estandar.

Ninguno de los dos flujos deberia, en el diseño normal de esta aplicacion, exponer un secreto en
claro (las contrasenas nunca se persisten en las tablas de la aplicacion, solo sus hashes; el
envio de correo no incluye ninguna contrasena). Aun asi, se aplican varias capas de proteccion
para que un error de programacion futuro, o un caso no previsto, no conviertan el modo DEBUG en
una fuga de credenciales:

1. **`app.core.log_redaction.SensitiveDataFilter`**, instalado sobre los manejadores del logger
   raiz (consola y fichero), sustituye por `***` en CUALQUIER mensaje de log (no solo en los dos
   flujos anteriores):
   - Los valores exactos de los secretos conocidos por la configuracion cargada: la contrasena de
     bind LDAP, la de la cuenta de servicio de restablecimiento de contrasenas
     (`ldap.password_reset_bind_password`), la de la base de datos y la del servidor SMTP, y la
     "pepper" `security.secret_key`. Es el mecanismo principal: no depende de reconocer un
     patron, sino de saber exactamente que valores son secretos en esta instancia concreta de la
     aplicacion.
   - Como red de seguridad adicional, un patron generico `password=valor` o
     `"password": "valor"` (y las variantes `passwd`, `pwd`, `contrasena`, `secret`), para
     valores que no se conocen de antemano (por ejemplo, una contrasena nueva que llegara a
     interpolarse por error en un mensaje). Deliberadamente NO se acepta `password: valor` con la
     clave sin comillas: esta aplicacion registra constantemente lineas con el formato
     `"<ruta o mensaje>: <detalle>"` (por ejemplo, `"... POST /api/v1/auth/password: La
     contrasena actual no es correcta."`), y aceptar ese formato habria censurado el propio
     mensaje de error en lugar de proteger ningun secreto real.
2. **El intercambio de credenciales SMTP se oculta siempre**, con independencia del filtro
   anterior: el comando `AUTH` y, para mecanismos como `LOGIN` o `PLAIN`, la(s) linea(s) que le
   siguen viajan codificadas en base64 -- una codificacion, no un cifrado, trivialmente reversible
   -- por lo que no contienen literalmente la palabra "password" ni el valor en claro de la
   contrasena, y `SensitiveDataFilter` no podria reconocerlas. `_LoggingSMTP` las sustituye por un
   marcador fijo antes de que lleguen a registrarse.
3. **El cuerpo del correo tambien se oculta siempre**, por la misma razon que el punto anterior:
   contiene el enlace de restablecimiento con el token en claro, que durante su vigencia (ver
   arriba) equivale a la propia contrasena del usuario. `_LoggingSMTP` solo muestra tal cual los
   comandos SMTP reconocidos de la negociacion (`EHLO`, `STARTTLS`, `MAIL FROM`, `RCPT TO`,
   `DATA`, `QUIT`...); cualquier otro contenido enviado al servidor -- en la practica, el cuerpo
   del mensaje transmitido tras el comando `DATA` -- se considera no reconocido y se oculta por
   defecto.

Por el volumen de informacion adicional que registra (y pese a las protecciones anteriores), el
nivel `DEBUG` esta pensado para diagnostico puntual en un entorno controlado, no para uso
continuado en produccion.

## Registro de auditoria (`audit_log`)

Toda accion sensible queda registrada en la tabla `audit_log` (ver
[DATABASE.md](DATABASE.md)) a traves de `app.services.audit_service.log_action`: inicios de
sesion correctos y fallidos (`LOGIN_SUCCESS` / `LOGIN_FAILURE`), cierres de sesion (`LOGOFF`),
creacion y revocacion de API keys (`APIKEY_CREATED` / `APIKEY_DELETED`), consultas de grupos
(`GROUPS_QUERY`) y de perfil (`PROFILE_QUERY`), modificacion de atributos propios
(`PROFILE_UPDATED`) y de la foto de perfil (`PROFILE_PHOTO_UPDATED`; a diferencia del resto, la
CONSULTA de la foto -- `GET /me/photo` -- no se audita, ver mas abajo), cambios de contrasena
(`PASSWORD_CHANGED`) y solicitudes/confirmaciones de restablecimiento de contrasena por email
(`PASSWORD_RESET_REQUESTED` / `PASSWORD_RESET_CONFIRMED`, registradas SIEMPRE, incluso cuando el
email no coincide con ningun usuario, ver mas arriba), y creacion, revocacion logica, borrado
definitivo, envio por correo y verificacion de codigos de semillas TOTP (`TOTP_SEED_CREATED` /
`TOTP_SEED_DELETED` / `TOTP_SEED_PERMANENTLY_DELETED` / `TOTP_SEED_EMAILED` /
`TOTP_SEED_EMAIL_FAILED` / `TOTP_VERIFY_SUCCESS` / `TOTP_VERIFY_FAILURE`; nunca se registra la
semilla, el codigo ni el correo del usuario, solo el `seed_id` afectado), junto con el usuario
afectado (cuando se
conoce), la IP de origen y detalles adicionales en texto libre. El registro de auditoria se
confirma (`commit`) de forma inmediata e independiente de la
operacion de negocio que lo origina, de modo que un intento de login fallido quede registrado
igualmente aunque, por definicion, no se cree ninguna sesion en esa misma peticion. Esta tabla es
la base para responder preguntas de "quien hizo que, desde donde y cuando" durante una
investigacion de incidente o una auditoria periodica.
