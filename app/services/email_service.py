"""
Servicio de envio de correo, usado UNICAMENTE para el email de restablecimiento de contrasena
(ver ``app.services.password_reset_service`` y ``app.routers.password_reset``).

Implementado sobre ``smtplib``/``email`` (libreria estandar de Python): no anade ninguna
dependencia nueva al proyecto, consistente con el resto de servicios (que tampoco recurren a
librerias externas cuando la libreria estandar basta, por ejemplo ``hashlib``/``hmac``/``secrets``
en ``app.services.security``).

Este servicio NO decide nada sobre a quien enviar ni cuando: se limita a construir el mensaje y
entregarlo al servidor SMTP configurado. Toda la logica de negocio (existe el usuario, no se ha
superado el limite de tasa, etc.) vive en ``PasswordResetService``.

Cuando el logger de este modulo tiene el nivel DEBUG habilitado (``api.logging.level: DEBUG``),
``_enviar`` registra la negociacion SMTP completa (conexion, EHLO, STARTTLS, respuestas del
servidor) a traves de ``_LoggingSMTP``, util para diagnosticar problemas de entrega sin tener que
inspeccionar el trafico de red. Esa traza oculta siempre el intercambio de credenciales (comando
``AUTH`` y las lineas que le siguen) y el cuerpo del mensaje: ambos podrian revelar, el primero la
contrasena de la cuenta SMTP y el segundo el enlace de restablecimiento con el token en claro, que
durante su vigencia equivale a la propia contrasena del usuario. Ver ``_LoggingSMTP`` para el
detalle de que se considera "seguro" de mostrar y que no.
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage
from email.utils import make_msgid
from html import escape

from app.config import SmtpConfig
from app.core.tls import build_client_ssl_context

logger = logging.getLogger(__name__)

# Prefijos (en minusculas) de los comandos SMTP que se consideran seguros de registrar tal cual
# en la traza de depuracion: son los pasos de la negociacion que interesa ver para diagnosticar
# problemas de entrega, y no transportan ningun secreto. Cualquier otro contenido enviado al
# servidor (la negociacion AUTH, o el cuerpo del mensaje transmitido tras el comando DATA) se
# oculta por defecto -- ver ``_LoggingSMTP._print_debug``.
_COMANDOS_SMTP_SEGUROS = (
    "ehlo",
    "helo",
    "starttls",
    "mail from:",
    "rcpt to:",
    "data",
    "quit",
    "noop",
    "rset",
    "help",
    "vrfy",
    "expn",
)


class _LoggingSMTP(smtplib.SMTP):
    """
    Subclase de ``smtplib.SMTP`` que redirige la traza de depuracion del protocolo al logger de
    este modulo (``logger.debug``) en lugar de la salida estandar (comportamiento por defecto de
    ``smtplib.SMTP.set_debuglevel``), ocultando el contenido de la negociacion AUTH y del cuerpo
    del mensaje.

    Se activa unicamente cuando ``logger.isEnabledFor(logging.DEBUG)`` (ver ``_enviar``): fuera
    de modo DEBUG se usa ``smtplib.SMTP`` normal, sin ningun coste ni cambio de comportamiento.

    El comando ``AUTH`` y, para mecanismos como LOGIN o PLAIN, la(s) linea(s) que le siguen
    viajan codificados en base64 -- una codificacion, no un cifrado, trivialmente reversible --
    por lo que se sustituyen siempre por un marcador fijo en lugar de registrarse, con
    independencia de ``app.core.log_redaction.SensitiveDataFilter`` (pensado para secretos en
    texto plano que coinciden con un patron o un valor conocido, no para datos codificados en
    base64 que no lo hacen). Por la misma razon, el cuerpo completo del mensaje (transmitido tras
    el comando ``DATA`` mediante una llamada a ``send()`` independiente de la del propio comando)
    tampoco se muestra: contiene el enlace de restablecimiento con el token en claro.
    """

    def __init__(self, *args: object, **kwargs: object) -> None:
        # Deben inicializarse ANTES de invocar al constructor de la clase base: este ya intenta
        # conectar (y por tanto puede llamar a _print_debug) si se le pasa un host.
        self._auth_en_curso = False
        self.debuglevel = 1
        super().__init__(*args, **kwargs)

    def _print_debug(self, *args: object) -> None:
        texto = " ".join(str(arg) for arg in args)
        minuscula = texto.lower()

        if minuscula.startswith("send:"):
            contenido = texto.split(":", 1)[1].strip()
            if contenido[:2] in ("b'", 'b"'):
                contenido = contenido[1:]
            contenido = contenido.strip("'\"")
            contenido_minuscula = contenido.lower()

            if contenido_minuscula.startswith("auth"):
                self._auth_en_curso = True
                texto = "send: '<comando AUTH omitido: puede contener credenciales>'"
            elif self._auth_en_curso:
                texto = (
                    "send: '<respuesta de autenticacion omitida: "
                    "credenciales codificadas en base64>'"
                )
            elif not contenido_minuscula.startswith(_COMANDOS_SMTP_SEGUROS):
                texto = (
                    "send: '<contenido omitido: no es un comando SMTP reconocido, "
                    "probablemente el cuerpo del mensaje>'"
                )
        elif self._auth_en_curso and minuscula.startswith("reply:") and "334" not in texto:
            # Codigo de respuesta distinto de 334 ("continue"): la negociacion AUTH ha
            # terminado, con exito (235) o sin el (535, 501, 504...).
            self._auth_en_curso = False

        logger.debug("Negociacion SMTP -- %s", texto)


class EmailServiceError(Exception):
    """
    Error al conectar con el servidor SMTP configurado o al entregarle el mensaje.

    Cubre tanto problemas de configuracion (``smtp.host`` vacio, credenciales incorrectas) como
    de comunicacion (servidor caido, timeout de red). Quien capture esta excepcion en las capas
    superiores (routers) deberia normalmente traducirla en un error 503 (servicio no disponible),
    igual que ``LdapConnectionError`` para los fallos de LDAP.
    """


class EmailService:
    """
    Envia correos electronicos a traves del servidor SMTP configurado en la seccion ``smtp`` de
    :class:`app.config.AppConfig`.

    Se instancia normalmente una vez por peticion (igual que ``LdapService``), pasandole esa
    seccion de configuracion ya cargada.
    """

    def __init__(self, config: SmtpConfig) -> None:
        """
        Args:
            config: Seccion ``smtp`` de la configuracion de la aplicacion.
        """
        self._config = config

    def _entregar(self, mensaje: EmailMessage) -> None:
        """
        Entrega un ``EmailMessage`` ya construido al servidor SMTP configurado.

        Logica de conexion/entrega compartida por :meth:`_enviar` (correos simples en texto
        plano, como el de restablecimiento de contrasena) y por cualquier otro metodo que
        construya un mensaje mas elaborado (por ejemplo, :meth:`send_totp_seed_email`, que
        necesita HTML con una imagen embebida): ninguno de los dos repite la logica de conexion.

        Usa STARTTLS (conexion inicialmente en claro, luego cifrada) cuando ``config.use_tls``
        es ``True`` -- el mecanismo estandar de la practica totalidad de relays SMTP habituales
        (Office 365, el relay SMTP de Gmail, Postfix con submission en el puerto 587, etc.). No
        se ofrece un equivalente a "use_ssl" de la seccion ``ldap`` (SMTPS con TLS implicito, 465)
        porque STARTTLS sobre el puerto 587 es, hoy en dia, la configuracion recomendada y casi
        universal para el envio de correo saliente autenticado; si un despliegue concreto
        necesitara SMTPS puro, este metodo es el unico punto que habria que adaptar.

        Args:
            mensaje: Mensaje ya completo (asunto, remitente, destinatario y cuerpo), listo para
                entregarse tal cual.

        Raises:
            EmailServiceError: si ``config.host`` no esta configurado, o si falla la conexion,
                la autenticacion o el envio SMTP.
        """
        if not self._config.host:
            raise EmailServiceError(
                "El envio de correo no esta configurado ('smtp.host' esta vacio). Configure la "
                "seccion 'smtp' en config.yaml para habilitar el envio de correo."
            )

        # En modo DEBUG se usa la subclase que registra la negociacion SMTP (ver
        # _LoggingSMTP); en cualquier otro modo, smtplib.SMTP normal, sin coste adicional.
        smtp_cls = _LoggingSMTP if logger.isEnabledFor(logging.DEBUG) else smtplib.SMTP

        try:
            with smtp_cls(
                self._config.host, self._config.port, timeout=self._config.timeout_seconds
            ) as smtp:
                if self._config.use_tls:
                    # Sin "context", smtplib usa ssl._create_stdlib_context(), que NO verifica
                    # el certificado: quien se interponga en la red podria leer la contrasena
                    # SMTP, los enlaces de restablecimiento y las semillas TOTP enviadas. Se
                    # valida salvo que "smtp.verify_certificate" sea false (ver app.core.tls).
                    smtp.starttls(
                        context=build_client_ssl_context(
                            self._config.ca_certs_file, self._config.verify_certificate
                        )
                    )
                if self._config.username and self._config.password:
                    smtp.login(self._config.username, self._config.password)
                smtp.send_message(mensaje)
        except (OSError, smtplib.SMTPException) as exc:
            raise EmailServiceError(
                f"No se ha podido enviar el correo a traves de '{self._config.host}': {exc}"
            ) from exc

    def _enviar(self, to_address: str, subject: str, body: str) -> None:
        """
        Construye un mensaje simple en texto plano y lo entrega (ver :meth:`_entregar`).

        Args:
            to_address: Direccion de correo del destinatario.
            subject: Asunto del mensaje.
            body: Cuerpo del mensaje, en texto plano.

        Raises:
            EmailServiceError: ver :meth:`_entregar`.
        """
        mensaje = EmailMessage()
        mensaje["Subject"] = subject
        mensaje["From"] = self._config.from_address or self._config.username or ""
        mensaje["To"] = to_address
        mensaje.set_content(body)
        self._entregar(mensaje)

    def send_password_reset_email(
        self, to_address: str, reset_link: str, ttl_minutes: int
    ) -> None:
        """
        Envia el correo de restablecimiento de contrasena.

        Deliberadamente en texto plano (sin HTML): un mensaje mas simple, mas dificil de
        aprovechar para *phishing* visual, y suficiente para un enlace y una explicacion breve.

        Args:
            to_address: Direccion de correo del destinatario (la misma que se busco en LDAP).
            reset_link: Enlace completo de restablecimiento
                (``{frontend.public_url}/reset-password?token=<token>``), construido por
                ``PasswordResetService``.
            ttl_minutes: Minutos de vigencia del token, para incluir en el texto del mensaje.

        Raises:
            EmailServiceError: ver :meth:`_enviar`.
        """
        asunto = "Restablecimiento de contrasena"
        cuerpo = (
            "Hemos recibido una solicitud para restablecer la contrasena de tu cuenta.\n\n"
            f"Para continuar, abre el siguiente enlace (valido durante {ttl_minutes} minutos):\n"
            f"{reset_link}\n\n"
            "Si no has solicitado este cambio, puedes ignorar este mensaje: tu contrasena no se "
            "vera afectada.\n"
        )
        self._enviar(to_address, asunto, cuerpo)

    def send_webauthn_registered_email(self, to_address: str, description: str) -> None:
        """
        Avisa al usuario de que se ha registrado una llave de seguridad nueva en su cuenta: si no
        ha sido el, alguien con su contrasena y una sesion abierta podria entrar con esa llave.

        Raises:
            EmailServiceError: ver :meth:`_enviar`.
        """
        asunto = "Nueva llave de seguridad registrada"
        cuerpo = (
            "Se ha registrado una nueva llave de seguridad en tu cuenta:\n\n"
            f"    {description}\n\n"
            "Si has sido tu, no tienes que hacer nada.\n\n"
            "Si no la reconoces, entra en el autoservicio, revoca esa llave y cambia tu "
            "contrasena cuanto antes.\n"
        )
        self._enviar(to_address, asunto, cuerpo)

    def send_totp_seed_email(
        self,
        to_address: str,
        description: str,
        algorithm: str,
        digits: int,
        period_seconds: int,
        secret_base32: str,
        qr_png: bytes,
    ) -> None:
        """
        Envia por correo los datos de una semilla TOTP recien creada: descripcion, algoritmo,
        digitos, periodo, el secreto en Base32 (para introducirlo a mano) y un codigo QR
        EMBEBIDO como imagen (generado por el llamador con
        ``app.services.qrcode_util.generate_qr_png``), para que quien lo reciba pueda
        escanearlo directamente desde el propio correo sin depender de haber guardado el codigo
        QR mostrado en el navegador en el momento de la creacion.

        A diferencia de :meth:`send_password_reset_email` (deliberadamente en texto plano, ver
        su docstring), este mensaje se construye como ``multipart/alternative`` (texto plano +
        HTML) con la imagen del codigo QR incrustada como parte ``multipart/related`` de la
        alternativa HTML (referenciada con ``cid:``, no como un adjunto aparte): es la unica
        forma de que el codigo QR aparezca EMBEBIDO en el propio cuerpo del correo en los
        clientes de correo habituales, en lugar de como un adjunto suelto.

        IMPORTANTE: ``secret_base32`` es tan sensible como la propia semilla en claro. Este
        metodo nunca lo registra en el log (ni siquiera en modo DEBUG: ``_LoggingSMTP`` ya
        oculta por defecto el cuerpo completo del mensaje transmitido tras el comando ``DATA``,
        ver su docstring). ``description`` es texto libre elegido por el usuario al crear la
        semilla: se escapa (``html.escape``) antes de insertarlo en el cuerpo HTML, para no
        abrir una via de inyeccion HTML a traves de ese campo.

        Args:
            to_address: Direccion de correo del destinatario (la direccion LDAP del propio
                usuario autenticado, resuelta por el router; nunca un valor de la peticion).
            description: Descripcion de la semilla, elegida por el usuario al crearla.
            algorithm: Algoritmo HMAC de la semilla (``"SHA1"``, ``"SHA256"`` o ``"SHA512"``).
            digits: Numero de digitos del codigo TOTP.
            period_seconds: Duracion, en segundos, de cada paso de tiempo.
            secret_base32: Semilla en claro, codificada en Base32 sin relleno.
            qr_png: Contenido (bytes) de la imagen PNG del codigo QR ya generada, a partir de la
                URI ``otpauth://`` CANONICA reconstruida por el llamador (nunca a partir de un
                valor recibido del cliente).

        Raises:
            EmailServiceError: ver :meth:`_entregar`.
        """
        # Defensa en profundidad ADEMAS de la validacion de "CreateTotpSeedRequest.description"
        # (ver app.schemas.totp): esta ultima ya impide crear una semilla con un salto de linea
        # en la descripcion, pero se colapsa aqui tambien cualquier espacio en blanco (incluidos
        # "\r"/"\n") a un unico espacio antes de usarla como asunto, por si una fila ya
        # existente en base de datos se hubiera creado antes de esa validacion. Sin esto,
        # "EmailMessage.__setitem__" rechazaria con un ValueError sin control (en lugar de un
        # error HTTP claro) cualquier valor de cabecera que contuviera un salto de linea.
        descripcion_asunto = " ".join(description.split())
        asunto = f"Nueva semilla TOTP registrada: {descripcion_asunto}"

        mensaje = EmailMessage()
        mensaje["Subject"] = asunto
        mensaje["From"] = self._config.from_address or self._config.username or ""
        mensaje["To"] = to_address

        mensaje.set_content(
            f"Se ha generado una nueva semilla TOTP ('{description}') para tu cuenta.\n\n"
            f"Algoritmo: {algorithm}\n"
            f"Digitos: {digits}\n"
            f"Periodo: {period_seconds} segundos\n"
            "Secreto (Base32, para introducirlo a mano si tu aplicacion autenticadora no "
            f"puede escanear un codigo QR): {secret_base32}\n\n"
            "El codigo QR para escanear con tu aplicacion autenticadora solo es visible en la "
            "version HTML de este correo.\n\n"
            "IMPORTANTE: si no reconoces esta accion, revoca de inmediato esta semilla desde tu "
            "perfil y ponte en contacto con el administrador del servicio.\n"
        )

        cid_qr = make_msgid(domain="totp.local")
        mensaje.add_alternative(
            f"""\
<html>
  <body>
    <p>Se ha generado una nueva semilla TOTP (<strong>{escape(description)}</strong>) para tu
    cuenta.</p>
    <ul>
      <li>Algoritmo: {escape(algorithm)}</li>
      <li>Digitos: {digits}</li>
      <li>Periodo: {period_seconds} segundos</li>
      <li>Secreto (Base32): <code>{escape(secret_base32)}</code></li>
    </ul>
    <p>Escanea este codigo QR con tu aplicacion autenticadora:</p>
    <img src="cid:{cid_qr[1:-1]}" alt="Codigo QR de la semilla TOTP" />
    <p><strong>IMPORTANTE:</strong> si no reconoces esta accion, revoca de inmediato esta
    semilla desde tu perfil y ponte en contacto con el administrador del servicio.</p>
  </body>
</html>
""",
            subtype="html",
        )
        # La imagen se relaciona con la parte HTML concreta (get_payload()[1]: tras
        # add_alternative(), el mensaje es multipart/alternative con la parte de texto plano en
        # la posicion 0 y la parte HTML en la posicion 1), no con el mensaje completo: es lo que
        # produce la estructura multipart/related anidada que los clientes de correo esperan
        # para renderizar una imagen embebida via "cid:" dentro de un cuerpo HTML.
        mensaje.get_payload()[1].add_related(qr_png, "image", "png", cid=cid_qr)

        self._entregar(mensaje)
