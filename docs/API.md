# API

Referencia funcional de los endpoints expuestos por el servicio. Todos ellos viven bajo el
prefijo `/api/v1/auth`, salvo el endpoint de salud (`/api/v1/health`).

> La documentacion interactiva completa (esquemas exactos, posibilidad de probar cada endpoint
> desde el navegador) vive en **Swagger UI**, disponible en la ruta configurada por
> `api.swagger.docs_url` (por defecto `/docs`) mientras `api.swagger.enabled` sea `true`. Este
> documento es un complemento narrativo, no un sustituto de esa documentacion generada
> automaticamente por FastAPI a partir del codigo.

## Autenticacion

La API admite **tres mecanismos de autenticacion** para los endpoints protegidos (todos salvo
`POST /login` y `GET /api/v1/health`), comprobados en este orden:

1. **Cabecera `Authorization: Bearer <valor>`.** El valor puede ser el `access_token` devuelto por
   `POST /login` (el mismo identificador de sesion que la cookie, solo que en el cuerpo de la
   respuesta) o una API key generada con `POST /apikeys`. Es el mecanismo recomendado para probar
   la API desde el boton "Authorize" de Swagger UI y para clientes API/programaticos:

   ```
   Authorization: Bearer k3f9A-9dqP7hZ1v2Q3rS4tU5wX6yZ...
   ```

2. **Cookie de sesion.** Tras un `POST /login` correcto, la respuesta tambien incluye una cookie
   (cuyo nombre es el configurado en `api.session.cookie_name`, por defecto `api_session`) que el
   cliente debe reenviar en peticiones posteriores. La cookie se emite con los atributos
   `HttpOnly`, `Secure` y `SameSite` segun la configuracion (`api.session`); ver
   [SECURITY.md](SECURITY.md). Solo se comprueba si no hubo credenciales Bearer validas.
3. **Cabecera `X-API-Key`.** Alternativa pensada para clientes que no gestionan cookies ni la
   cabecera `Authorization` (scripts, integraciones, tareas programadas). Se envia el valor
   completo de una API key previamente generada:

   ```
   X-API-Key: apk_9f3a2b1c.k3f9A-9dqP...
   ```

Si una peticion no incluye ninguna de las tres formas anteriores de forma valida, el endpoint
protegido responde `401 Unauthorized` con un cuerpo `{"detail": "..."}` (ver
`app.schemas.common.ErrorResponse`).

## `GET /api/v1/health`

Comprobacion de vida del servicio (*health check*). No requiere autenticacion.

**Respuesta 200:**

```json
{
  "status": "ok"
}
```

## `POST /api/v1/auth/login`

Autentica a un usuario y abre una sesion. Admite dos formas de autenticacion en el cuerpo de la
peticion: credenciales LDAP (`username` + `password`) o una API key ya existente (`username` +
`api_key`). Debe proporcionarse `password` o `api_key`; si no se indica ninguno de los dos, la
peticion se rechaza.

**Request:**

```json
{
  "username": "jdoe",
  "password": "contrasena-del-usuario"
}
```

o bien, autenticando con una API key:

```json
{
  "username": "jdoe",
  "api_key": "apk_9f3a2b1c.k3f9A-9dqP..."
}
```

**Respuesta 200** (cuerpo `LoginResponse`, y ademas la cookie de sesion en la cabecera
`Set-Cookie` de la respuesta):

```json
{
  "username": "jdoe",
  "display_name": "Jane Doe",
  "email": "jdoe@midominio.local",
  "session_expires_at": "2026-08-05T18:30:00Z",
  "access_token": "k3f9A-9dqP7hZ1v2Q3rS4tU5wX6yZ7aB8cD9eF0gH1i",
  "token_type": "bearer"
}
```

El campo `access_token` es, a nivel interno, el mismo token que se fija en la cookie de sesion
(ver [SECURITY.md](SECURITY.md)); se entrega tambien en el cuerpo de la respuesta para poder
usarse como cabecera `Authorization: Bearer <access_token>` en clientes que no gestionan cookies,
o para pegarlo directamente en el boton "Authorize" de Swagger UI (ver mas abajo).

**Codigos de estado posibles:**

| Codigo | Motivo                                                                          |
|--------|-----------------------------------------------------------------------------------|
| 200    | Autenticacion correcta; se crea una nueva sesion.                                 |
| 400    | No se ha proporcionado ni `password` ni `api_key` en la peticion.                 |
| 401    | Credenciales invalidas (usuario/contrasena incorrectos, o API key invalida/caducada/revocada). |
| 429    | Demasiados intentos fallidos para ese usuario o desde esa IP (`security.auth_rate_limit`): reintente tras los segundos de la cabecera `Retry-After`. Durante el bloqueo no se consulta LDAP, ni siquiera con la contrasena correcta. |
| 422    | El cuerpo de la peticion no cumple el esquema `LoginRequest` (por ejemplo, falta `username`). |
| 503    | No se ha podido establecer conexion con ningun servidor LDAP configurado.         |

### Como probar en Swagger UI

Para probar los endpoints protegidos desde la documentacion interactiva (`/docs`) sin depender de
que el navegador gestione la cookie de sesion, siga estos pasos:

1. Ejecute `POST /api/v1/auth/login` (con "Try it out") indicando `username` y `password`, o
   `username` y `api_key`.
2. Copie el valor del campo `access_token` de la respuesta.
3. Pulse el boton **Authorize** (icono de candado, arriba a la derecha de `/docs`) y pegue ahi ese
   valor, **sin** escribir la palabra "Bearer" delante: Swagger la añade automaticamente.
4. A partir de ese momento, todas las llamadas realizadas desde "Try it out" incluyen la cabecera
   `Authorization: Bearer <access_token>` de forma automatica, sin necesidad de volver a
   autenticarse en cada endpoint.

Una API key generada con `POST /api/v1/auth/apikeys` puede pegarse exactamente igual en ese mismo
cuadro de "Authorize", como alternativa al `access_token` de una sesion.

## `GET /api/v1/auth/groups`

Devuelve los grupos LDAP (`memberOf`) del usuario autenticado. Requiere autenticacion (cookie de
sesion o `X-API-Key`).

**Respuesta 200** (cuerpo `GroupsResponse`):

```json
{
  "username": "jdoe",
  "groups": ["administradores", "usuarios-vpn"]
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                    |
|--------|--------------------------------------------------------------|
| 200    | Consulta correcta.                                           |
| 401    | No se ha proporcionado autenticacion valida.                  |
| 503    | No se ha podido consultar el directorio LDAP.                 |

## `POST /api/v1/auth/apikeys`

Genera una nueva API key de larga duracion para el usuario autenticado. Requiere una **sesion
iniciada con usuario y contrasena** (cookie o Bearer). Rechaza con 403 tanto las peticiones
autenticadas con una API key (`X-API-Key` o Bearer) como las que usan una sesion obtenida haciendo
`POST /login` con una API key: si no, una clave filtrada bastaria para generar otras y conservar
el acceso aunque se revocase la original.

Con una sesion abierta con una **llave de seguridad sin contrasena**
(`POST /webauthn/login/verify`) hay que enviar ademas `current_password`: generar una API key
exige siempre haber demostrado la contrasena del usuario.

**Request** (cuerpo `GenerateApiKeyRequest`, todos los campos opcionales):

```json
{
  "description": "Script de backups nocturno",
  "expiration_months": 6,
  "current_password": "solo si se entro con una llave de seguridad"
}
```

Si no se indica `expiration_months`, se usa el valor por defecto de la configuracion
(`security.api_key.default_expiration_months`).

**Respuesta 201** (cuerpo `GenerateApiKeyResponse`):

```json
{
  "key_id": "apk_9f3a2b1c",
  "api_key": "apk_9f3a2b1c.k3f9A-9dqP...",
  "expires_at": "2027-02-05T10:15:00Z",
  "description": "Script de backups nocturno"
}
```

> **Importante:** el campo `api_key` (el valor completo y en claro de la clave) solo se devuelve
> en esta respuesta. No se almacena en ningun sitio y no puede recuperarse mas adelante; si se
> pierde, la unica opcion es revocar la clave y generar una nueva.

**Codigos de estado posibles:**

| Codigo | Motivo                                          |
|--------|-----------------------------------------------------|
| 201    | API key creada correctamente.                       |
| 401    | No se ha proporcionado autenticacion valida, o `current_password` incorrecta. |
| 403    | Se ha intentado generar la clave con una API key, o con una sesion iniciada con una API key, en lugar de con una sesion iniciada con contrasena; o falta `current_password` en una sesion abierta con llave de seguridad. |
| 429    | Demasiadas contrasenas incorrectas (`security.auth_rate_limit`). |
| 503    | El directorio LDAP no esta disponible (al comprobar `current_password`). |
| 422    | El cuerpo de la peticion no cumple el esquema.       |

## `GET /api/v1/auth/apikeys`

Lista las API keys del usuario autenticado (activas, caducadas o revocadas). Requiere
autenticacion. Nunca se devuelve el secreto de la clave, unicamente sus metadatos.

**Respuesta 200** (lista de `ApiKeyInfo`):

```json
[
  {
    "key_id": "apk_9f3a2b1c",
    "description": "Script de backups nocturno",
    "created_at": "2026-08-05T10:15:00Z",
    "expires_at": "2027-02-05T10:15:00Z",
    "revoked": false,
    "last_used_at": "2026-08-05T12:00:00Z"
  }
]
```

**Codigos de estado posibles:**

| Codigo | Motivo                                     |
|--------|-------------------------------------------------|
| 200    | Listado devuelto correctamente (puede ser `[]`). |
| 401    | No se ha proporcionado autenticacion valida.     |

## `DELETE /api/v1/auth/apikeys/{key_id}`

Revoca una API key propiedad del usuario autenticado. Requiere autenticacion. Solo puede
revocarse una clave que pertenezca al usuario que hace la peticion; una clave ajena (aunque el
`key_id` se conozca o se adivine) se trata como inexistente.

**Respuesta 200** (cuerpo `DeleteApiKeyResponse`):

```json
{
  "key_id": "apk_9f3a2b1c",
  "revoked": true,
  "message": "La API key se ha revocado correctamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                 |
|--------|----------------------------------------------------------------------------|
| 200    | La clave se ha encontrado y revocado.                                      |
| 401    | No se ha proporcionado autenticacion valida.                               |
| 404    | No existe ninguna API key con ese `key_id` que pertenezca al usuario autenticado. |

## `POST /api/v1/auth/totp/seeds`

Genera una nueva semilla TOTP (contrasena de un solo uso basada en tiempo, RFC 6238) para el
usuario autenticado. Requiere autenticacion (cualquier metodo: cookie, bearer o API key). A
diferencia de `PATCH /me`/`POST /password`, no toca LDAP y por tanto no exige `current_password`.

**Request** (cuerpo `CreateTotpSeedRequest`, `algorithm` opcional):

```json
{
  "description": "Google Authenticator - movil personal",
  "algorithm": "SHA1"
}
```

Si se omite `algorithm`, se usa el valor por defecto del servidor
(`security.totp.default_algorithm`, `"SHA1"` salvo que se reconfigure). Los valores admitidos
son `"SHA1"`, `"SHA256"` y `"SHA512"`.

**Respuesta 201** (cuerpo `CreateTotpSeedResponse`):

```json
{
  "id": 7,
  "description": "Google Authenticator - movil personal",
  "algorithm": "SHA1",
  "digits": 6,
  "period_seconds": 30,
  "secret_base32": "JBSWY3DPEHPK3PXP",
  "otpauth_uri": "otpauth://totp/API%20LDAP:jperez?secret=JBSWY3DPEHPK3PXP&issuer=API%20LDAP&algorithm=SHA1&digits=6&period=30",
  "created_at": "2026-08-11T10:15:00Z",
  "message": "La semilla TOTP se ha generado correctamente. Guarde 'secret_base32' u 'otpauth_uri' de forma segura: no volveran a mostrarse."
}
```

> **Importante:** `secret_base32` y `otpauth_uri` contienen la semilla en claro (en dos formatos
> equivalentes: para introducirla manualmente, o para generar un codigo QR a partir de la URI) y
> solo se devuelven en esta respuesta. A partir de este momento solo se conserva **cifrada** en
> el servidor (ver [SECURITY.md](SECURITY.md)); si se pierden, la unica opcion es revocar la
> semilla y generar una nueva. Mientras el cuadro de revelado siga visible en el cliente (y por
> tanto ese `otpauth_uri` siga disponible ahi), tambien puede pedirse un envio por correo con
> `POST /totp/seeds/{seed_id}/email`, ver mas abajo.
>
> **Si se elige `algorithm` distinto de `"SHA1"`:** `secret_base32` NO lleva codificado el
> algoritmo. Si se introduce a mano en la aplicacion autenticadora (en lugar de escanear un QR
> generado a partir de `otpauth_uri`, o de importar esa URI completa), la mayoria de
> aplicaciones asumen `SHA1` por defecto en su formulario de entrada manual -- los codigos
> calculados con `SHA1` NUNCA coincidiran con los que verifica el servidor para una semilla
> `SHA256`/`SHA512`, salvo que se cambie tambien el algoritmo en ese formulario. Es la causa mas
> habitual de que la verificacion "no funcione" con estos dos algoritmos (ver
> [SECURITY.md](SECURITY.md#semillas-totp-la-unica-excepcion-cifrada-no-hasheada-de-este-proyecto)).
> La propia respuesta de este endpoint incluye este mismo aviso en el campo `message` cuando
> aplica.

**Codigos de estado posibles:**

| Codigo | Motivo                                                                     |
|--------|----------------------------------------------------------------------------|
| 201    | Semilla creada correctamente.                                              |
| 400    | El usuario ha alcanzado el numero maximo de semillas permitido (`security.totp.max_seeds_per_user`). |
| 401    | No se ha proporcionado autenticacion valida.                               |
| 422    | El cuerpo de la peticion no cumple el esquema (falta `description`, o `algorithm` no es uno de los admitidos). |

## `POST /api/v1/auth/totp/seeds/{seed_id}/email`

Envia por correo, a la direccion **YA REGISTRADA en LDAP** del usuario autenticado (nunca a una
direccion indicada en la peticion), los datos de la semilla indicada: descripcion, algoritmo,
digitos, periodo, el secreto en Base32 y un codigo QR generado en el servidor (embebido como
imagen en el cuerpo HTML del correo, no como adjunto). Pensado para justo despues de crear una
semilla, como alternativa a depender unicamente de haber escaneado el QR en el momento.

**Request** (cuerpo `EmailTotpSeedRequest`):

```json
{
  "otpauth_uri": "otpauth://totp/API%20LDAP:jperez?secret=JBSWY3DPEHPK3PXP&issuer=API%20LDAP&algorithm=SHA1&digits=6&period=30"
}
```

Como el secreto en claro no se conserva en el servidor tras la creacion de la semilla, debe
reenviarse aqui el mismo `otpauth_uri` que se recibio en `POST /totp/seeds`. Este valor se usa
**unicamente** para comprobar que corresponde realmente a `seed_id` (comparando el secreto que
codifica contra el almacenado, cifrado, en el servidor); nunca se reenvia tal cual por correo, el
mensaje se reconstruye siempre a partir de los datos ya almacenados.

**Respuesta 200** (cuerpo `EmailTotpSeedResponse`):

```json
{
  "message": "Se ha enviado un correo a tu direccion registrada con los datos de esta semilla."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                     |
|--------|----------------------------------------------------------------------------|
| 200    | Correo enviado correctamente.                                             |
| 401    | No se ha proporcionado autenticacion valida.                               |
| 404    | No existe ninguna semilla con ese `seed_id` que pertenezca al usuario autenticado. |
| 409    | El usuario autenticado no tiene ninguna direccion de correo registrada en LDAP. |
| 422    | `otpauth_uri` ausente/mal formado, o su secreto no corresponde a la semilla indicada. |
| 503    | El directorio LDAP o el servidor SMTP no estan disponibles.               |

## `GET /api/v1/auth/totp/seeds`

Lista las semillas TOTP del usuario autenticado (activas o revocadas). Requiere autenticacion.
Nunca se devuelve la semilla, ni en claro ni cifrada, unicamente sus metadatos.

**Respuesta 200** (lista de `TotpSeedInfo`):

```json
[
  {
    "id": 7,
    "description": "Google Authenticator - movil personal",
    "algorithm": "SHA1",
    "digits": 6,
    "period_seconds": 30,
    "created_at": "2026-08-11T10:15:00Z",
    "last_used_at": "2026-08-11T10:20:00Z",
    "revoked": false,
    "revoked_at": null
  }
]
```

**Codigos de estado posibles:**

| Codigo | Motivo                                     |
|--------|-------------------------------------------------|
| 200    | Listado devuelto correctamente (puede ser `[]`). |
| 401    | No se ha proporcionado autenticacion valida.     |

## `DELETE /api/v1/auth/totp/seeds/{seed_id}`

Revoca (invalida logicamente) una semilla TOTP propiedad del usuario autenticado. Requiere
autenticacion. Solo puede revocarse una semilla que pertenezca al usuario que hace la peticion;
una semilla ajena (aunque el `seed_id` se conozca o se adivine) se trata como inexistente. La
fila se conserva en el historico (`GET /totp/seeds` sigue devolviendola, con `revoked: true`);
para eliminarla por completo ver `DELETE /totp/seeds/{seed_id}/permanent` mas abajo.

**Respuesta 200** (cuerpo `DeleteTotpSeedResponse`):

```json
{
  "id": 7,
  "revoked": true,
  "message": "La semilla TOTP se ha revocado correctamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                   |
|--------|--------------------------------------------------------------------------|
| 200    | La semilla se ha encontrado y revocado.                                  |
| 401    | No se ha proporcionado autenticacion valida.                             |
| 404    | No existe ninguna semilla con ese `seed_id` que pertenezca al usuario autenticado. |

## `DELETE /api/v1/auth/totp/seeds/{seed_id}/permanent`

Elimina **definitivamente** (borrado fisico de la fila, sin posibilidad de recuperacion) la
semilla TOTP indicada, siempre que exista y pertenezca al usuario autenticado. A diferencia de
`DELETE /totp/seeds/{seed_id}` (revocacion logica: la fila se conserva en el historico), tras
esta operacion la semilla deja de aparecer incluso en `GET /totp/seeds`. Funciona igual sobre
una semilla activa o ya revocada; no es necesario revocarla antes. Requiere autenticacion y la
misma proteccion de propiedad que el resto de operaciones sobre semillas.

**Respuesta 200** (cuerpo `PermanentlyDeleteTotpSeedResponse`):

```json
{
  "id": 7,
  "deleted": true,
  "message": "La semilla TOTP se ha eliminado definitivamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                   |
|--------|--------------------------------------------------------------------------|
| 200    | La semilla se ha encontrado y eliminado definitivamente.                 |
| 401    | No se ha proporcionado autenticacion valida.                             |
| 404    | No existe ninguna semilla con ese `seed_id` que pertenezca al usuario autenticado. |

## `POST /api/v1/auth/totp/verify`

Comprueba si el codigo TOTP indicado es valido para **alguna** de las semillas activas (no
revocadas) del usuario autenticado, dentro de la ventana de validez configurada en el servidor
(`security.totp.valid_window`). Un mismo codigo, una vez aceptado, no puede volver a aceptarse
para la misma semilla (proteccion frente a reuso), aunque siga dentro de su ventana de validez
temporal.

**Request** (cuerpo `VerifyTotpRequest`):

```json
{
  "token": "123456"
}
```

**Respuesta 200** (cuerpo `VerifyTotpResponse`):

```json
{
  "valid": true,
  "seed_id": 7,
  "description": "Google Authenticator - movil personal",
  "message": "El codigo TOTP es valido."
}
```

Si el codigo no es valido para ninguna semilla activa, la respuesta sigue siendo **200** (no un
error) con `"valid": false` y `"seed_id"`/`"description"` a `null`.

**Codigos de estado posibles:**

| Codigo | Motivo                                                      |
|--------|--------------------------------------------------------------|
| 200    | Verificacion realizada (`valid` indica si el codigo era correcto). |
| 401    | No se ha proporcionado autenticacion valida.                 |
| 429    | Demasiados codigos incorrectos (`security.auth_rate_limit`): reintente tras los segundos de la cabecera `Retry-After`. |
| 422    | `token` no cumple el formato esperado (solo digitos, 6 a 8 caracteres). |

## Llaves de seguridad (WebAuthn): `/api/v1/auth/webauthn/...`

Llaves FIDO2/WebAuthn (YubiKey, Thetis, passkeys...) como segundo factor alternativo al TOTP y
como acceso sin contrasena. Solo con `security.webauthn.enabled` (si no, `404`); ver
[SECURITY.md](SECURITY.md#llaves-de-seguridad-fido2webauthn).

Cada ceremonia tiene dos pasos: pedir las **opciones** (que incluyen un reto de un solo uso,
`challenge_id`) y enviar la **respuesta de la llave**. Las opciones (`public_key`) son las de
`navigator.credentials.create()`/`get()` en JSON, con los binarios en base64url; la respuesta
(`credential`) es el `PublicKeyCredential` en JSON (`credential.toJSON()`, o lo que devuelve
`@simplewebauthn/browser`). `origin` es la URL (`https://host[:puerto]`) de la pagina donde se
usa la llave, y debe estar en `security.webauthn.origins`.

| Metodo y ruta | Autenticacion | Para que |
|---|---|---|
| `GET /webauthn/config` | Publico | `{enabled, passwordless_enabled, rp_id}`: si el cliente debe ofrecer las llaves. |
| `POST /webauthn/credentials/options` | Sesion (no API key) | Inicio del registro. Cuerpo `{origin, current_password}`: exige SIEMPRE la contrasena. |
| `POST /webauthn/credentials` | Sesion (no API key) | Fin del registro. Cuerpo `{challenge_id, credential, description}`. `201` con la llave. Avisa por correo al usuario si hay SMTP. |
| `GET /webauthn/credentials` | Sesion, bearer o API key | Historico de llaves (activas y revocadas). Nunca incluye la clave publica ni el id. Con `mds_enabled`, `model` (nombre del modelo segun la FIDO Alliance) y `model_warning` (si el modelo tiene un problema de seguridad conocido); si no, `null`. `model_verified`: `true` si el modelo se comprobo al registrar la llave con el certificado del fabricante; si es `false`, el modelo es el que la llave dice ser. |
| `DELETE /webauthn/credentials/{id}` | Sesion o bearer (no API key) | Revoca la llave y cierra las sesiones abiertas con ella. `403` con una API key. |
| `DELETE /webauthn/credentials/{id}/permanent` | Sesion o bearer (no API key) | La borra del historico y cierra las sesiones abiertas con ella. `403` con una API key. |
| `POST /webauthn/assertion/options` | Sesion, bearer o API key | Segundo factor: opciones con las llaves activas del usuario. Cuerpo `{origin}`. `404` si no tiene ninguna. |
| `POST /webauthn/assertion/verify` | Sesion, bearer o API key | Segundo factor: `{challenge_id, credential}` -> `{valid, credential_id, description, user_verified, message}`. Como `/totp/verify`: `200` con `valid: false` si no es valida, `429` tras varios fallos. |
| `POST /webauthn/login/options` | Publico | Acceso sin contrasena: opciones sin lista de llaves y con PIN/biometria obligatorios. Cuerpo `{origin}`. `404` si `passwordless_enabled` es `false`; `429` si hay demasiados accesos pendientes a la vez (tope de 5000, frente a inundaciones). |
| `POST /webauthn/login/verify` | Publico | Acceso sin contrasena: `{challenge_id, credential}` -> mismo cuerpo y cookie que `POST /login`. `401` si la llave no es valida, no tiene PIN, no guarda la credencial o el usuario ya no existe en LDAP. |

Ejemplo de respuesta de `POST /webauthn/credentials/options`:

```json
{
  "challenge_id": "Yq3...",
  "public_key": {
    "rp": {"name": "API LDAP", "id": "midominio.com"},
    "user": {"id": "q8Z...", "name": "jperez", "displayName": "Juan Perez"},
    "challenge": "mT4...",
    "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
    "timeout": 180000,
    "excludeCredentials": [],
    "authenticatorSelection": {"residentKey": "preferred", "requireResidentKey": false, "userVerification": "preferred"},
    "attestation": "none",
    "extensions": {"credProps": true}
  }
}
```

La sesion abierta con `POST /webauthn/login/verify` es como cualquier otra, salvo que deja de
valer si se revoca la llave y que, para generar API keys, debe enviar `current_password`.

## `GET /api/v1/auth/me`

Devuelve el valor ACTUAL, leido directamente de LDAP, de los atributos configurados en
`ldap.self_service_editable_attributes` (los mismos que acepta `PATCH /me`, ver mas abajo) MAS
tres grupos de atributos de solo lectura: los de nombre de usuario y de nombre para mostrar
(tipicamente `uid` y `cn`), y `modifyTimestamp` (fecha/hora de la ultima modificacion de la
entrada, mantenida automaticamente por el propio servidor LDAP, devuelta ya formateada como
`"dd/mm/aa hh:mm:ss"`). A diferencia de `PATCH /me` y `POST /password`, es un endpoint de solo
lectura: le basta la autenticacion HTTP habitual (cookie, bearer o `X-API-Key`), **no** exige
`current_password`.

**Respuesta 200** (cuerpo `UserAttributesResponse`):

```json
{
  "username": "jdoe",
  "attributes": {
    "uid": "jdoe",
    "cn": "Jane Doe",
    "displayName": "Jane",
    "mail": "jdoe@midominio.local",
    "telephoneNumber": "+34600000000",
    "mobile": null,
    "description": null,
    "st": "Barcelona",
    "o": "Mi Empresa",
    "l": "Barcelona",
    "modifyTimestamp": "05/08/26 16:30:12"
  }
}
```

Un valor `null` indica que el usuario no tiene ese atributo en el directorio. Las claves de
`attributes` son siempre nombres de atributo LDAP en crudo, igual que en el cuerpo de
`PATCH /me`: la respuesta de este endpoint puede usarse directamente como punto de partida para
construir una peticion a `PATCH /me` (quitando `uid`/`cn`/`modifyTimestamp`, que ese endpoint
rechazaria de todos modos por ser de solo lectura).

**Codigos de estado posibles:**

| Codigo | Motivo                                                    |
|--------|--------------------------------------------------------------|
| 200    | Consulta correcta.                                           |
| 401    | No se ha proporcionado autenticacion valida.                  |
| 503    | No se ha podido consultar el directorio LDAP.                 |

## `PATCH /api/v1/auth/me`

Modifica uno o mas atributos propios del usuario autenticado en el directorio LDAP (por ejemplo
`mail`, `telephoneNumber`, `cn` o `description`). Requiere autenticacion (cookie, bearer o
`X-API-Key`).

> **Importante:** ademas de la autenticacion HTTP habitual, este endpoint exige reenviar
> `current_password` (la contrasena LDAP actual del usuario) en el cuerpo de la peticion,
> **independientemente del mecanismo de autenticacion usado para la propia peticion HTTP**. Esa
> contrasena se usa para abrir una conexion LDAP nueva haciendo *bind* como el propio usuario
> (nunca con la cuenta de servicio), de forma que son las ACL de autoservicio del directorio las
> que autorizan o rechazan el cambio, no la API. Ver [SECURITY.md](SECURITY.md) y
> [LDAP.md](LDAP.md).

Solo se permiten claves de atributo incluidas en la configuracion del servidor
(`ldap.self_service_editable_attributes`, por defecto `cn`, `mail`, `telephoneNumber` y
`description`); ademas, un conjunto fijo de atributos sensibles (`userPassword`, `memberOf`,
`uid`, `objectClass`, `dn`) se rechaza **siempre**, aunque se hubieran incluido por error en esa
configuracion.

**Request** (cuerpo `UpdateProfileRequest`):

```json
{
  "current_password": "MiContrasenaActual123",
  "attributes": {
    "mail": "jperez@midominio.local",
    "telephoneNumber": "+34600000000"
  }
}
```

**Respuesta 200** (cuerpo `UpdateProfileResponse`):

```json
{
  "username": "jperez",
  "updated_attributes": {
    "mail": "jperez@midominio.local",
    "telephoneNumber": "+34600000000"
  },
  "message": "Los atributos indicados se han actualizado correctamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                                    |
|--------|--------------------------------------------------------------------------------------------|
| 200    | Los atributos se han modificado correctamente.                                             |
| 400    | Se ha solicitado modificar algun atributo no permitido para autoservicio.                  |
| 401    | No se ha proporcionado autenticacion valida, o `current_password` no es correcta.          |
| 429    | Demasiados intentos con una `current_password` incorrecta (mismo contador que `POST /login` del usuario): reintente tras los segundos de la cabecera `Retry-After`. |
| 403    | El directorio LDAP ha rechazado el cambio por permisos insuficientes (ACL de autoservicio). |
| 422    | El cuerpo de la peticion no cumple el esquema (por ejemplo, `attributes` esta vacio).       |
| 503    | No se ha podido establecer conexion con ningun servidor LDAP configurado.                  |

## `POST /api/v1/auth/me/photo`

Sube o reemplaza la foto de perfil (atributo LDAP binario `jpegPhoto`) del usuario autenticado.
Requiere autenticacion (cookie, bearer o `X-API-Key`).

> **Importante:** a diferencia del resto de endpoints de este router, el cuerpo de la peticion
> es `multipart/form-data`, no JSON: el campo `photo` con el propio fichero y el campo
> `current_password` (contrasena LDAP actual) como campo de formulario, exigido por el mismo
> motivo que en `PATCH /me` y `POST /password` (ver [SECURITY.md](SECURITY.md)).

El fichero se valida antes de enviarlo a LDAP: no puede estar vacio, no puede superar
`ldap.self_service_photo_max_size_kb` (200 KB por defecto) y debe empezar por la cabecera
JPEG/JFIF (no basta con declarar `Content-Type: image/jpeg`; el contenido real se comprueba).

**Request** (`multipart/form-data`, no JSON):

```
POST /api/v1/auth/me/photo
Content-Type: multipart/form-data; boundary=...

current_password: MiContrasenaActual123
photo: <contenido binario del fichero .jpg>
```

**Respuesta 200** (cuerpo `UpdatePhotoResponse`):

```json
{
  "username": "jperez",
  "size_bytes": 45213,
  "message": "La foto de perfil se ha actualizado correctamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                                       |
|--------|-----------------------------------------------------------------------------------------------|
| 200    | La foto se ha actualizado correctamente.                                                      |
| 400    | El fichero esta vacio, no parece una imagen JPEG valida, o no se ha enviado ningun fichero.    |
| 401    | No se ha proporcionado autenticacion valida, o `current_password` no es correcta.             |
| 429    | Demasiados intentos con una `current_password` incorrecta (mismo contador que `POST /login` del usuario): reintente tras los segundos de la cabecera `Retry-After`. |
| 403    | El directorio LDAP ha rechazado el cambio por permisos insuficientes (ACL de autoservicio).    |
| 413    | El fichero supera `ldap.self_service_photo_max_size_kb`.                                       |
| 503    | No se ha podido establecer conexion con ningun servidor LDAP configurado.                     |

## `GET /api/v1/auth/me/photo`

Devuelve el contenido binario (`Content-Type: image/jpeg`) de la foto de perfil ACTUAL del
usuario autenticado, leida directamente de LDAP -- pensado para usarse tal cual como `src` de
una etiqueta `<img>` (por ejemplo `<img src="/api/v1/auth/me/photo">`), reutilizando la cookie de
sesion habitual del navegador. Igual que `GET /me`, es de solo lectura y **no** exige
`current_password`; a diferencia de el, no registra la consulta en auditoria (ver
[SECURITY.md](SECURITY.md#foto-de-perfil-jpegphoto)).

> **Nota sobre autenticacion Bearer/API key sin cookie:** una etiqueta `<img>` no puede adjuntar
> una cabecera `Authorization` personalizada. Un cliente que autentique exclusivamente con
> Bearer o `X-API-Key` debe obtener la imagen con una peticion propia (por ejemplo `fetch`) y
> construir una URL `blob:` para el `<img>`, en lugar de apuntar directamente su `src` a este
> endpoint.

**Respuesta 200:** el cuerpo es el contenido binario de la imagen (no un JSON), con cabecera
`Content-Type: image/jpeg`.

**Codigos de estado posibles:**

| Codigo | Motivo                                                             |
|--------|----------------------------------------------------------------------|
| 200    | Consulta correcta; el cuerpo de la respuesta es la imagen.           |
| 401    | No se ha proporcionado autenticacion valida.                         |
| 404    | El usuario autenticado no tiene foto de perfil configurada en LDAP.  |
| 503    | No se ha podido consultar el directorio LDAP.                       |

## `POST /api/v1/auth/password`

Cambia la propia contrasena LDAP del usuario autenticado. Requiere autenticacion (cookie, bearer
o `X-API-Key`).

> **Importante:** igual que en `PATCH /me`, este endpoint exige reenviar `current_password` en el
> cuerpo de la peticion, independientemente del mecanismo de autenticacion HTTP usado. El cambio
> se realiza mediante *bind* como el propio usuario, intentando primero la operacion extendida
> RFC 3062 y, si el servidor no la soporta, con un *fallback* a `MODIFY_REPLACE` del atributo
> `userPassword` con un hash SSHA (ver [LDAP.md](LDAP.md)).

Si el cambio tiene exito, se invalidan **todas** las sesiones activas del usuario (igual que
`/logoff`) y se borra la cookie de sesion de esta misma respuesta, forzando a reautenticarse con
la contrasena nueva en todas partes. **Las API keys existentes no se revocan**: son credenciales
independientes de la contrasena LDAP por diseño (ver [SECURITY.md](SECURITY.md)).

**Request** (cuerpo `ChangePasswordRequest`):

```json
{
  "current_password": "MiContrasenaActual123",
  "new_password": "MiContrasenaNueva456",
  "new_password_confirmation": "MiContrasenaNueva456"
}
```

**Respuesta 200** (cuerpo `ChangePasswordResponse`):

```json
{
  "username": "jperez",
  "message": "La contrasena se ha cambiado correctamente. Se han cerrado todas las sesiones activas (incluida la actual); debera volver a iniciar sesion con la nueva contrasena. Las API keys existentes no se han visto afectadas."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                                       |
|--------|-----------------------------------------------------------------------------------------------|
| 200    | La contrasena se ha cambiado correctamente; se han invalidado todas las sesiones del usuario. |
| 401    | No se ha proporcionado autenticacion valida, o `current_password` no es correcta.             |
| 429    | Demasiados intentos con una `current_password` incorrecta (mismo contador que `POST /login` del usuario): reintente tras los segundos de la cabecera `Retry-After`. |
| 403    | El directorio LDAP ha rechazado el cambio por permisos insuficientes (ACL de autoservicio).   |
| 422    | `new_password_confirmation` no coincide con `new_password`, o el directorio LDAP ha rechazado la nueva contrasena por su politica de contrasenas (el mensaje del servidor se incluye en `detail`). |
| 503    | No se ha podido establecer conexion con ningun servidor LDAP configurado.                     |

## `POST /api/v1/auth/password-reset/request`

Endpoint **PUBLICO** (sin autenticacion): el usuario indica su email; si existe en LDAP y no se
ha superado el limite de solicitudes, se le envia un correo con un enlace de un solo uso para
restablecer su contrasena.

> **Diferencia clave con `POST /password`:** ese endpoint exige la contrasena ACTUAL y hace
> *bind* como el propio usuario. Este flujo es para cuando el usuario **no tiene** la contrasena
> actual (la ha olvidado): el cambio se hace con una cuenta de servicio con permiso de escritura
> sobre `userPassword` de terceros (ver [LDAP.md](LDAP.md)), nunca con las ACL de autoservicio.

> **Proteccion contra enumeracion de usuarios** (ver [SECURITY.md](SECURITY.md)): este endpoint
> responde **SIEMPRE** 202 con el mismo mensaje generico, exista o no el email en LDAP y se haya
> superado o no el limite de solicitudes. No existe un 404 para "email no encontrado": eso es
> exactamente lo que no se debe revelar.

**Request** (cuerpo `PasswordResetRequestRequest`):

```json
{
  "email": "jperez@midominio.local"
}
```

**Respuesta 202** (cuerpo `PasswordResetRequestResponse`, siempre igual):

```json
{
  "message": "Si el correo indicado existe en nuestro directorio, recibiras en breve un enlace para restablecer tu contrasena."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                                       |
|--------|-----------------------------------------------------------------------------------------------|
| 202    | Solicitud procesada (con o sin efecto real: exista o no el email, se haya limitado o no).     |
| 422    | El campo `email` no tiene formato de correo valido.                                           |
| 503    | El directorio LDAP no esta disponible (fallo real de infraestructura, no de negocio). Un fallo del servidor SMTP **no** cambia la respuesta (`202`): el correo se envia despues de responder y el resultado queda en la auditoria. |

## `POST /api/v1/auth/password-reset/confirm`

Endpoint **PUBLICO** (sin autenticacion): el token de un solo uso recibido por email hace de
credencial. Si es valido, fuerza el cambio de contrasena en LDAP con la cuenta de servicio de
restablecimiento e invalida **todas** las sesiones activas del usuario (mismo efecto que
`/logoff`: un reseteo por perdida de contrasena es un escenario de recuperacion de cuenta,
cualquier sesion previa podria estar comprometida), incluidas las abiertas con una API key o con
una llave de seguridad. **No revoca las API keys, ni las llaves de seguridad, ni las semillas
TOTP**, igual que `POST /password`: el usuario las revoca desde su sesion si sospecha de un uso
ilicito (selfservice se lo recomienda en la pantalla de API keys).

> **Un unico codigo 400** para "token invalido/caducado/usado", para "la confirmacion de
> contrasena no coincide" y para "LDAP rechaza la nueva contrasena por su politica" -- a
> diferencia de `POST /password`, que distingue 401/403/422 para casos analogos -- para no dar
> pistas adicionales a quien intente adivinar o reutilizar tokens ajenos.

**Request** (cuerpo `PasswordResetConfirmRequest`):

```json
{
  "token": "Rt5w9F2q...(token recibido por email)",
  "new_password": "NuevaClaveSegura123",
  "new_password_confirmation": "NuevaClaveSegura123"
}
```

**Respuesta 200** (cuerpo `PasswordResetConfirmResponse`):

```json
{
  "username": "jperez",
  "message": "Tu contrasena se ha restablecido correctamente. Ya puedes iniciar sesion con ella. Por seguridad se han cerrado todas tus sesiones. Tus API keys siguen activas: si crees que alguien ha usado tu cuenta, revocalas tras iniciar sesion."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                                                                       |
|--------|-----------------------------------------------------------------------------------------------|
| 200    | La contrasena se ha restablecido correctamente; se han invalidado todas las sesiones del usuario. |
| 400    | Token inexistente, caducado o ya usado; `new_password_confirmation` no coincide con `new_password`; o el directorio LDAP ha rechazado la nueva contrasena por su politica o por permisos insuficientes de la cuenta de servicio de restablecimiento. |
| 422    | `new_password` no cumple la validacion de esquema (menos de 8 caracteres), o faltan campos obligatorios. |
| 503    | No se ha podido establecer conexion con ningun servidor LDAP configurado.                     |

## `POST /api/v1/auth/logoff`

Cierra sesion: invalida **todas** las sesiones activas del usuario autenticado (no solo la
sesion usada en la peticion actual) y borra la cookie de sesion del navegador. Requiere
autenticacion.

**Respuesta 200** (cuerpo `LogoffResponse`):

```json
{
  "message": "Sesion cerrada correctamente."
}
```

**Codigos de estado posibles:**

| Codigo | Motivo                                        |
|--------|----------------------------------------------------|
| 200    | Sesion cerrada correctamente.                      |
| 401    | No se ha proporcionado autenticacion valida.        |

## Formato de los errores

Todos los errores devueltos por la API siguen el mismo formato (`app.schemas.common.ErrorResponse`):

```json
{
  "detail": "Descripcion legible del error, en espanol."
}
```
