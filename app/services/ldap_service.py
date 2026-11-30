"""
Servicio de autenticacion y consulta contra un directorio LDAP (OpenLDAP o
compatible), implementado sobre la libreria ``ldap3``.

Estrategia de pool de servidores
---------------------------------
La configuracion (``ldap.servers``) permite declarar varios servidores LDAP,
cada uno con una ``priority``. A partir de ellos se construye un unico
``ldap3.ServerPool`` que ``ldap3`` usa internamente para elegir a que
servidor conectarse en cada operacion, segun la estrategia configurada en
``ldap.connection_strategy``:

- ``"ACTIVE_PASSIVE"``: se traduce en la estrategia ``ldap3.FIRST``. Los
  servidores se ordenan por ``priority`` (ascendente) al construir el pool, y
  ``ldap3`` intenta siempre el primero de la lista; solo si no esta
  disponible pasa al siguiente. Esto da un comportamiento de failover
  ordenado: un servidor primario y uno o mas de respaldo.
- ``"ROUND_ROBIN"``: se traduce en la estrategia ``ldap3.ROUND_ROBIN``.
  ``ldap3`` reparte las conexiones sucesivas entre todos los servidores del
  pool de forma ciclica, repartiendo la carga entre ellos.

El pool se construye una unica vez en ``LdapService.__init__`` y se reutiliza
para todas las conexiones que abre esta instancia del servicio (tanto la de
servicio como las de validacion de usuario); es ``ldap3`` quien decide, en
cada conexion nueva, contra que servidor fisico conectarse segun la
estrategia.

Flujo de doble bind (autenticacion de un usuario)
--------------------------------------------------
Nunca se comprueba la contrasena de un usuario reutilizando la conexion de
servicio, ni se guarda esa contrasena en ningun sitio. El flujo es
deliberadamente de "doble bind":

1. **Bind de servicio**: se abre (o se reutiliza, ver mas abajo) una
   ``Connection`` autenticada con la cuenta de servicio (``bind_dn`` /
   ``bind_password``) definida en la configuracion. Esta conexion solo se usa
   para *buscar* usuarios en el directorio, nunca para validar contrasenas
   de usuarios finales.
2. **Busqueda del usuario**: con esa conexion de servicio se busca, bajo
   ``user_search_base``, la entrada cuyo filtro sea
   ``user_search_filter.format(username=username)``, solicitando los
   atributos configurados en ``ldap.attributes`` (incluido ``member_of``).
   Esto proporciona el DN completo del usuario, necesario para el paso 3.
3. **Bind de usuario (en una conexion NUEVA)**: se crea una segunda
   ``Connection``, completamente independiente de la de servicio, contra el
   DN encontrado en el paso 2 y con la contrasena proporcionada por el
   usuario. Si ``connection.bind()`` tiene exito, las credenciales son
   validas; si lo rechaza, son invalidas. Esta conexion se cierra
   inmediatamente despues de comprobar el resultado, se use o no.

Este diseno evita dos problemas habituales de las implementaciones
simplistas: (a) nunca se envia la contrasena del usuario final por el mismo
canal/estado que la cuenta de servicio, y (b) se protege frente a un caso muy
conocido de "bypass" de autenticacion en LDAP: si un cliente envia una
contrasena vacia, muchos servidores LDAP la interpretan como un "bind
anonimo" y lo aceptan como exitoso. Por eso ``authenticate`` rechaza
explicitamente las contrasenas vacias antes de intentar el bind de usuario.

Reutilizacion de la conexion de servicio (``pool_lifetime_seconds``)
----------------------------------------------------------------------
A diferencia de la conexion de validacion de usuario (que SIEMPRE es nueva,
por seguridad), la conexion de servicio si se cachea internamente en la
instancia de ``LdapService`` durante como maximo
``ldap.pool_lifetime_seconds`` segundos, para evitar reabrir una conexion TCP
y repetir el bind de servicio en cada busqueda. Pasado ese tiempo (o si la
conexion cacheada ha dejado de estar activa), se descarta y se crea una
nueva. Esta es una decision de diseno propia de este modulo (el contrato del
proyecto no especifica el mecanismo exacto de uso de
``pool_lifetime_seconds``), documentada aqui para que quede constancia.

Bind como el propio usuario (operaciones de autoservicio que SI modifican)
----------------------------------------------------------------------------
``authenticate`` (arriba) usa el bind de usuario unicamente para COMPROBAR
credenciales: nunca modifica nada con esa conexion. Los metodos
:meth:`LdapService.change_password` y
:meth:`LdapService.update_user_attributes` reutilizan el mismo patron de
localizar primero el DN con la conexion de servicio y despues abrir una
conexion NUEVA con bind como el propio usuario, pero a diferencia de
``authenticate`` SI usan esa conexion despues para escribir en el
directorio (cambiar la contrasena o modificar atributos). Esto es
deliberado: si esas escrituras se hicieran con la conexion de servicio (que
normalmente tiene permisos amplios), seria la propia API quien decidiria de
facto si el cambio es valido. Al hacer bind como el propio usuario, son las
ACL de autoservicio configuradas en el servidor LDAP las que autorizan o
rechazan cada operacion; la API se limita a proporcionar el canal. Ver el
docstring de :meth:`change_password` para el detalle completo, incluyendo el
patron RFC 3062 con fallback a ``MODIFY_REPLACE``.
"""

from __future__ import annotations

import ssl
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime

from ldap3 import (
    ALL,
    FIRST,
    HASHED_SALTED_SHA,
    MODIFY_REPLACE,
    ROUND_ROBIN,
    SUBTREE,
    Connection,
    Server,
    ServerPool,
    Tls,
)
from ldap3.core.exceptions import LDAPException, LDAPStartTLSError
from ldap3.utils.conv import escape_filter_chars
from ldap3.utils.hashed import hashed

from app.config import LdapConfig


class LdapConnectionError(Exception):
    """
    Error de conexion/comunicacion con el directorio LDAP.

    Cubre situaciones de infraestructura o configuracion (servidor caido,
    timeout de red, cuenta de servicio mal configurada, error al buscar en el
    directorio, etc.), es decir, cualquier fallo que NO se deba a que las
    credenciales del usuario final sean incorrectas. Quien capture esta
    excepcion en las capas superiores (routers) deberia normalmente
    traducirla en un error 5xx (servicio no disponible), no en un 401.
    """


class LdapAuthenticationError(Exception):
    """
    Error de autenticacion: el usuario no existe en el directorio o las
    credenciales proporcionadas (contrasena) son incorrectas.

    Quien capture esta excepcion en las capas superiores (routers) deberia
    normalmente traducirla en un error 401 (no autorizado). Tambien se usa
    en los metodos de autoservicio (:meth:`LdapService.change_password` y
    :meth:`LdapService.update_user_attributes`) cuando la ``old_password``
    proporcionada no permite completar el bind como el propio usuario.
    """


class LdapPermissionError(Exception):
    """
    El directorio LDAP ha aceptado el bind como el propio usuario (la
    contrasena actual proporcionada es correcta) pero ha rechazado la
    operacion de autoservicio solicitada (cambio de contrasena o de
    atributos propios) por permisos insuficientes segun sus propias ACL
    (Access Control Lists), tipicamente detectado a partir de un resultado
    LDAP ``insufficientAccessRights``.

    Quien capture esta excepcion en las capas superiores (routers) deberia
    normalmente traducirla en un error 403 (prohibido).
    """


class LdapPasswordPolicyError(Exception):
    """
    El directorio LDAP ha rechazado la nueva contrasena propuesta en
    :meth:`LdapService.change_password` por no cumplir su propia politica
    de contrasenas (longitud, historico, complejidad, caducidad, etc.),
    tipicamente detectado a partir de un resultado LDAP
    ``constraintViolation`` (por ejemplo, impuesto por un overlay
    ``ppolicy`` en OpenLDAP).

    Quien capture esta excepcion en las capas superiores (routers) deberia
    normalmente traducirla en un error 422 (entidad no procesable),
    incluyendo en la respuesta el mensaje que el propio servidor LDAP haya
    proporcionado sobre el motivo del rechazo.
    """


def _format_ldap_timestamp(value: datetime | str | None) -> str | None:
    """
    Da formato ``"dd/mm/aa hh:mm:ss"`` a un valor de timestamp operacional de LDAP (por ejemplo
    ``modifyTimestamp``).

    Acepta dos formas de entrada, segun lo que devuelva ``ldap3`` para ese atributo concreto:

    - Un ``datetime.datetime`` ya parseado: ``ldap3`` reconoce automaticamente la sintaxis LDAP
      "Generalized Time" (la que usan ``modifyTimestamp``/``createTimestamp``) y devuelve un
      ``datetime`` directamente, SIEMPRE que el ``Server`` se haya construido con
      ``get_info=ALL`` (ver :meth:`LdapService._build_server_pool`), que es lo que permite a
      ``ldap3`` conocer el esquema del directorio. Es el caso habitual.
    - Una cadena en el formato LDAP "generalized time" en crudo (por ejemplo
      ``"20260805143012Z"``), por si el servidor no expusiera esa informacion de esquema y
      ``ldap3`` no pudiera reconocer el tipo del atributo: se intenta parsear manualmente antes
      de darse por vencido.

    Args:
        value: El valor tal cual lo devuelve ``ldap3`` para el atributo (o ``None`` si el usuario
            no tiene ese atributo en el directorio).

    Returns:
        La fecha/hora formateada como ``"dd/mm/aa hh:mm:ss"`` (dia/mes/anyo de 2 cifras
        hora:minuto:segundo), ``None`` si ``value`` es ``None``, o el valor original sin
        formatear (como mejor alternativa disponible, en lugar de perder el dato) si no coincide
        con ningun formato reconocido.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        return value.strftime("%d/%m/%y %H:%M:%S")

    text = str(value)
    for formato_generalized_time in ("%Y%m%d%H%M%SZ", "%Y%m%d%H%M%S%z", "%Y%m%d%H%M%S"):
        try:
            return datetime.strptime(text, formato_generalized_time).strftime("%d/%m/%y %H:%M:%S")
        except ValueError:
            continue

    return text


# Atributo operacional que se solicita SIEMPRE en la busqueda de usuario (ver
# LdapService._search_user_entry), independientemente de lo configurado en
# "ldap.self_service_editable_attributes": es un atributo de solo lectura, mantenido por el
# propio servidor LDAP (registra la fecha/hora de la ultima modificacion de la entrada), nunca
# editable por autoservicio de perfil (ver el conjunto "_ATRIBUTOS_SIEMPRE_PROHIBIDOS" de
# app.routers.profile). Su valor se formatea con _format_ldap_timestamp() antes de exponerse en
# LdapUser.attributes.
_MODIFY_TIMESTAMP_ATTRIBUTE = "modifyTimestamp"

# Atributo LDAP binario (esquema "inetOrgPerson", RFC 2798) donde se guarda la foto de perfil
# del usuario, en formato JPEG/JFIF. Al ser binario y no formar parte de "ldap.attributes" ni de
# "ldap.self_service_editable_attributes" (ver app.config.PROHIBITED_SELF_SERVICE_ATTRIBUTES,
# que lo excluye explicitamente de esa lista), tiene su propio par de metodos dedicados
# (get_user_photo/update_user_photo) y su propio par de endpoints
# (GET/POST /api/v1/auth/me/photo, ver app.routers.profile), en lugar de tratarse como uno mas
# de los atributos de texto gestionados por PATCH/GET /me.
_PHOTO_ATTRIBUTE = "jpegPhoto"


@dataclass
class LdapUser:
    """
    Representa un usuario tal y como se ha leido del directorio LDAP.

    Attributes:
        dn: Distinguished Name completo del usuario dentro del directorio.
        username: Nombre de usuario (valor del atributo LDAP mapeado en
            ``ldap.attributes.username``, tipicamente ``"uid"``).
        display_name: Nombre para mostrar (valor del atributo LDAP mapeado en
            ``ldap.attributes.display_name``, tipicamente ``"cn"``).
        email: Direccion de correo electronico (valor del atributo LDAP
            mapeado en ``ldap.attributes.email``, tipicamente ``"mail"``), o
            ``None`` si el usuario no tiene ese atributo en el directorio.
        member_of: Lista de DNs COMPLETOS de los grupos a los que pertenece
            el usuario (valor del atributo LDAP mapeado en
            ``ldap.attributes.member_of``, tipicamente ``"memberOf"``). Para
            obtener solo los nombres CN de esos grupos, usar
            :meth:`LdapService.get_user_groups`.
        attributes: Diccionario ``{nombre_atributo_LDAP: valor}`` con el
            valor ACTUAL de: el atributo de nombre de usuario
            (``ldap.attributes.username``, tipicamente ``"uid"``), el de
            nombre para mostrar (``ldap.attributes.display_name``,
            tipicamente ``"cn"``) y todos los atributos configurados en
            ``ldap.self_service_editable_attributes``. Pensado para el
            endpoint ``GET /api/v1/auth/me`` (ver ``app.routers.profile``):
            a diferencia de ``username``/``display_name`` (siempre
            presentes, con nombre de campo fijo), este diccionario usa los
            nombres de atributo LDAP EN CRUDO como claves -- igual que el
            cuerpo de ``PATCH /api/v1/auth/me`` -- porque la lista de
            atributos editables es dinamica (viene de la configuracion, no
            del contrato fijo de esta clase). Vacio por defecto para no
            romper construcciones existentes de ``LdapUser`` que no lo
            necesiten (por ejemplo, en tests).
    """

    dn: str
    username: str
    display_name: str
    email: str | None
    member_of: list[str] = field(default_factory=list)
    attributes: dict[str, str | None] = field(default_factory=dict)


class LdapService:
    """
    Encapsula toda la interaccion con el/los servidor(es) LDAP configurados:
    autenticacion de usuarios (doble bind), busqueda de usuarios y obtencion
    de sus grupos.

    Se instancia normalmente una vez por peticion (o de forma cacheada, segun
    decida la capa de dependencias de FastAPI) pasandole la seccion
    ``ldap`` de :class:`app.config.AppConfig` obtenida via
    ``app.config.get_settings()``.
    """

    def __init__(self, config: LdapConfig) -> None:
        """
        Inicializa el servicio y construye el ``ServerPool`` de ``ldap3`` a
        partir de ``config.servers``, segun la estrategia indicada en
        ``config.connection_strategy``.

        Args:
            config: Seccion ``ldap`` de la configuracion de la aplicacion.
        """
        self._config = config
        self._pool: ServerPool = self._build_server_pool(config)

        # Cache de la conexion de servicio (bind_dn/bind_password). Ver la
        # explicacion de "Reutilizacion de la conexion de servicio" en el
        # docstring del modulo. Protegida con un lock porque una misma
        # instancia de LdapService podria compartirse entre hilos si la capa
        # de dependencias de FastAPI decide reutilizarla.
        self._service_lock = threading.Lock()
        self._service_connection: Connection | None = None
        self._service_connection_created_at: float = 0.0

    def close(self) -> None:
        """
        Cierra (``unbind``) la conexion de servicio cacheada, si la hay.

        El servicio se crea por peticion (ver ``app.dependencies.get_ldap_service``, que llama a
        este metodo al terminar). Sin cerrarla, cada peticion dejaba una conexion abierta con el
        servidor LDAP hasta que el recolector de ciclos de Python la liberaba (ldap3 mantiene
        referencias circulares entre la conexion y su estrategia), sin un ``unbind`` limpio.
        Llamarlo varias veces es inocuo.
        """
        with self._service_lock:
            connection, self._service_connection = self._service_connection, None
        if connection is not None:
            try:
                connection.unbind()
            except LDAPException:
                pass

    def __enter__(self) -> LdapService:
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Construccion del pool de servidores
    # ------------------------------------------------------------------

    @staticmethod
    def _build_server_pool(config: LdapConfig) -> ServerPool:
        """
        Construye un ``ldap3.ServerPool`` a partir de ``config.servers``.

        Los servidores se ordenan por ``priority`` ascendente antes de
        anadirlos al pool: para la estrategia ``FIRST`` (activo/pasivo) esto
        determina el orden de failover; para ``ROUND_ROBIN`` el orden inicial
        es indiferente en cuanto al reparto, pero se mantiene por
        consistencia y para que los logs/depuracion sean predecibles.

        Args:
            config: Seccion ``ldap`` de la configuracion de la aplicacion.

        Returns:
            Un ``ServerPool`` con un ``ldap3.Server`` por cada entrada de
            ``config.servers``, listo para usarse al construir conexiones.
        """
        pool_strategy = FIRST if config.connection_strategy == "ACTIVE_PASSIVE" else ROUND_ROBIN

        ordered_servers = sorted(config.servers, key=lambda server_cfg: server_cfg.priority)

        # Sin un "tls=" explicito, ldap3 construye un Tls() con validate=CERT_NONE, tanto para
        # LDAPS como para STARTTLS: el trafico va cifrado pero se acepta CUALQUIER certificado,
        # de modo que quien se interponga en la red puede capturar la contrasena de la cuenta
        # de servicio y las de cada usuario que hace login. Con "ldap.verify_certificate: true"
        # se usa CERT_REQUIRED: ldap3 valida la cadena (contra "ca_certs_file" o, si no se
        # indica, el almacen del sistema) y el nombre de host del certificado frente a "host" de
        # cada servidor. Con false (valor por defecto) se mantiene CERT_NONE (ver app.core.tls).
        # version=None hace que ldap3 use ssl.create_default_context() (versiones minimas de
        # TLS seguras). Sirve tanto para LDAPS como para Connection.start_tls(). Se crea uno por
        # servidor para enviar su nombre como SNI: un servidor detras de un balanceador que
        # enruta por SNI presentaria si no su certificado por defecto, y fallaria la
        # comprobacion del nombre de host.
        servers = [
            Server(
                host=server_cfg.host,
                port=server_cfg.port,
                use_ssl=config.use_ssl,
                tls=Tls(
                    validate=ssl.CERT_REQUIRED if config.verify_certificate else ssl.CERT_NONE,
                    ca_certs_file=config.ca_certs_file,
                    sni=server_cfg.host,
                ),
                get_info=ALL,
                connect_timeout=config.timeout_seconds,
            )
            for server_cfg in ordered_servers
        ]

        return ServerPool(servers, pool_strategy, active=True, exhaust=True)

    # ------------------------------------------------------------------
    # Construccion y apertura de conexiones individuales
    # ------------------------------------------------------------------

    def _build_connection(self, user_dn: str, password: str) -> Connection:
        """
        Crea (sin abrir ni hacer bind todavia) una ``Connection`` nueva de
        ``ldap3`` contra el pool de servidores, con las credenciales
        indicadas.

        Se usa tanto para la conexion de servicio como para la conexion de
        validacion de un usuario final; en ningun caso se comparte una misma
        instancia de ``Connection`` entre ambos usos.

        Args:
            user_dn: DN (o cuenta de servicio) con el que se hara el bind.
            password: Contrasena correspondiente a ``user_dn``.

        Returns:
            Una ``Connection`` de ``ldap3`` lista para pasar a
            :meth:`_open_and_bind`, que es quien controla explicitamente el
            orden ``open() -> start_tls() -> bind()``.

            Notese que se usa ``lazy=False`` deliberadamente: con
            ``lazy=True`` ``ldap3`` puede DIFERIR la ejecucion real de
            ``bind()`` (devolviendo ``True`` de forma "optimista", con
            ``connection.result`` todavia en ``None``, hasta que una
            operacion posterior fuerza su ejecucion real). Este servicio
            depende de que ``bind()`` sea sincrono e inmediato -- tanto
            ``_open_and_bind`` como ``_bind_as_user`` comprueban su valor de
            retorno justo despues de llamarlo -- por lo que combinarlo con
            ``lazy=True`` puede dejar una operacion de escritura posterior
            (por ejemplo el ``MODIFY`` de :meth:`change_password` o
            :meth:`update_user_attributes`) ejecutandose antes de que el
            bind se haya completado realmente en el servidor, que entonces
            la rechaza como no autenticada (error LDAP tipico:
            "modifications require authentication") aunque el bind se haya
            reportado como exitoso.
        """
        # auto_referrals=False: por defecto, ldap3 sigue automaticamente cualquier referral
        # (resultado LDAP 10) hacia CUALQUIER host, abriendo una conexion nueva con el mismo
        # usuario y contrasena pero SIN el Tls de _build_server_pool (para una URL ldap:// usa
        # un Tls() sin validacion de certificado, o incluso un bind en claro). Eso anularia la
        # validacion del certificado y entregaria las credenciales a un host no configurado.
        # El servicio solo debe hablar con los servidores de "ldap.servers".
        return Connection(
            self._pool,
            user=user_dn,
            password=password,
            auto_bind=False,
            lazy=False,
            raise_exceptions=False,
            receive_timeout=self._config.timeout_seconds,
            auto_referrals=False,
        )

    def _open_and_bind(self, connection: Connection) -> bool:
        """
        Abre la conexion (aplicando STARTTLS si ``config.use_tls`` esta
        activo y no se esta usando ya LDAPS) y realiza el bind.

        Nota: ``config.use_ssl`` (LDAPS, TLS implicito en el propio socket)
        y ``config.use_tls`` (STARTTLS sobre una conexion en claro) son
        mecanismos alternativos; si ``use_ssl`` ya esta activo, el servidor
        ``Server`` ya se construyo con TLS implicito y no tiene sentido
        (ademas de no ser valido en la mayoria de servidores) negociar
        STARTTLS de nuevo sobre esa misma conexion.

        Args:
            connection: Conexion previamente creada con
                :meth:`_build_connection`.

        Returns:
            ``True`` si el bind se ha aceptado, ``False`` si el servidor lo
            ha rechazado (credenciales incorrectas). Los errores de
            comunicacion (servidor caido, timeout, fallo de STARTTLS, etc.)
            se propagan como excepciones ``ldap3.core.exceptions.LDAPException``
            para que el llamador decida como traducirlas.

        Raises:
            LDAPStartTLSError: si ``connection.start_tls()`` devuelve
                explicitamente ``False`` (el servidor rechaza la
                negociacion STARTTLS sin llegar a lanzar una excepcion por
                si mismo). Antes esta comprobacion no se hacia y el codigo
                seguia adelante intentando el ``bind()`` igualmente sobre
                una conexion cuyo estado de cifrado era incierto.
        """
        if self._config.use_tls and not self._config.use_ssl:
            connection.open()
            if not connection.start_tls():
                raise LDAPStartTLSError(
                    f"El servidor rechazo la negociacion STARTTLS: {connection.last_error}"
                )
        return connection.bind()

    # ------------------------------------------------------------------
    # Conexion de servicio (cacheada, solo para busquedas)
    # ------------------------------------------------------------------

    def _get_service_connection(self) -> Connection:
        """
        Devuelve una conexion de servicio (bind_dn/bind_password) valida,
        reutilizando la cacheada internamente si todavia esta activa y no ha
        superado ``config.pool_lifetime_seconds``, o creando una nueva en
        caso contrario.

        Esta conexion se usa EXCLUSIVAMENTE para operaciones de busqueda en
        el directorio; nunca se reutiliza para validar la contrasena de un
        usuario final (ver el flujo de doble bind en el docstring del
        modulo).

        Returns:
            Una ``Connection`` de ``ldap3`` con el bind de servicio ya
            realizado con exito.

        Raises:
            LdapConnectionError: si no se puede abrir la conexion o el
                servidor rechaza el bind de la cuenta de servicio (lo cual
                se interpreta como un problema de configuracion/
                infraestructura, no de un usuario final).
        """
        with self._service_lock:
            now = time.monotonic()
            connection_vigente = (
                self._service_connection is not None
                and self._service_connection.bound
                and (now - self._service_connection_created_at) < self._config.pool_lifetime_seconds
            )
            if connection_vigente:
                assert self._service_connection is not None
                return self._service_connection

            # La conexion cacheada (si existia) ha caducado o dejo de estar
            # activa: la descartamos antes de crear una nueva.
            if self._service_connection is not None:
                try:
                    self._service_connection.unbind()
                except LDAPException:
                    pass

            connection = self._build_connection(self._config.bind_dn, self._config.bind_password)
            try:
                bind_ok = self._open_and_bind(connection)
            except LDAPException as exc:
                raise LdapConnectionError(
                    "No se pudo establecer conexion con el servidor LDAP para realizar el "
                    f"bind de la cuenta de servicio: {exc}"
                ) from exc

            if not bind_ok:
                raise LdapConnectionError(
                    "El servidor LDAP rechazo el bind de la cuenta de servicio (ldap.bind_dn). "
                    "Revise 'ldap.bind_dn' y 'ldap.bind_password' en la configuracion."
                )

            self._service_connection = connection
            self._service_connection_created_at = now
            return connection

    # ------------------------------------------------------------------
    # Busqueda de usuarios
    # ------------------------------------------------------------------

    def _search_user_entry(
        self,
        connection: Connection,
        username: str,
        extra_attributes: list[str] | None = None,
    ):
        """
        Busca la entrada de un usuario en el directorio usando la conexion
        indicada (tipicamente la conexion de servicio).

        Args:
            connection: Conexion (ya con bind realizado) sobre la que
                ejecutar la busqueda.
            username: Nombre de usuario a buscar; se sustituye en
                ``config.user_search_filter`` mediante
                ``.format(username=username)``.
            extra_attributes: Atributos adicionales a solicitar, ademas de los habituales (ver
                mas abajo). Pensado UNICAMENTE para :meth:`get_user_photo`, que necesita el
                atributo binario ``jpegPhoto``: al no incluirse en la lista habitual, ninguna
                otra busqueda de usuario (login, consulta de grupos, ``GET /me``, etc.) paga el
                coste de transferir esa foto, potencialmente voluminosa, cuando no la necesita.
                ``None`` (el valor por defecto) no anade ningun atributo extra.

        Returns:
            La primera entrada (``ldap3.abstract.entry.Entry``) que cumple el
            filtro de busqueda, o ``None`` si no se ha encontrado ninguna.

        Raises:
            LdapConnectionError: si la operacion de busqueda falla por un
                problema de comunicacion con el directorio.
        """
        attrs = self._config.attributes
        # "username" se escapa con escape_filter_chars() (ldap3.utils.conv, implementa RFC 4515)
        # ANTES de sustituirlo en la plantilla "user_search_filter": sin este escapado, un
        # "username" que contuviera caracteres especiales de filtro LDAP (parentesis, asterisco,
        # barra invertida, NUL) podria alterar la estructura del filtro de busqueda ("inyeccion
        # de filtros LDAP"), por ejemplo para hacer que el filtro coincidiera con una entrada
        # distinta de la esperada. El resto de la plantilla (los parentesis literales que
        # delimitan el propio filtro) no se escapan, solo el VALOR sustituido.
        search_filter = self._config.user_search_filter.format(
            username=escape_filter_chars(username)
        )
        # Ademas de los 4 atributos "fijos" (username/display_name/email/
        # member_of) y del atributo operacional "modifyTimestamp" (siempre
        # de solo lectura, ver _MODIFY_TIMESTAMP_ATTRIBUTE), se solicitan
        # tambien todos los configurados en "ldap.self_service_editable_
        # attributes": los necesita "_entry_to_ldap_user" para poblar
        # "LdapUser.attributes", que a su vez usa el endpoint
        # GET /api/v1/auth/me (ver app.routers.profile) para devolver los
        # valores ACTUALES de esos atributos. Se deduplica con
        # "dict.fromkeys" (preserva el orden, a diferencia de un "set") por
        # si algun atributo fijo coincidiera tambien con uno de la lista
        # configurable (por ejemplo, "email" suele mapear a "mail", que a su
        # vez es tipicamente uno de los atributos editables), o con
        # "extra_attributes".
        requested_attributes = list(
            dict.fromkeys(
                [
                    attrs.username,
                    attrs.display_name,
                    attrs.email,
                    attrs.member_of,
                    _MODIFY_TIMESTAMP_ATTRIBUTE,
                    *self._config.self_service_editable_attributes,
                    *(extra_attributes or []),
                ]
            )
        )

        try:
            found = connection.search(
                search_base=self._config.user_search_base,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=requested_attributes,
            )
        except LDAPException as exc:
            raise LdapConnectionError(
                f"Error al buscar al usuario '{username}' en el directorio LDAP: {exc}"
            ) from exc

        if not found or not connection.entries:
            return None

        return connection.entries[0]

    def _entry_to_ldap_user(self, entry) -> LdapUser:
        """
        Convierte una entrada de ``ldap3`` (resultado de una busqueda) en un
        objeto :class:`LdapUser`, aplicando el mapeo de atributos definido en
        ``config.attributes``.

        Args:
            entry: Entrada devuelta por ``ldap3`` (``connection.entries[0]``).

        Returns:
            Instancia de :class:`LdapUser` con los campos ya normalizados a
            tipos de Python simples (``str`` / ``list[str]`` / ``None``).
        """
        attrs = self._config.attributes
        atributos_presentes = entry.entry_attributes

        def _single_value(attribute_name: str) -> str | None:
            if attribute_name not in atributos_presentes:
                return None
            values = entry[attribute_name].values
            if not values:
                return None
            return str(values[0])

        def _multi_value(attribute_name: str) -> list[str]:
            if attribute_name not in atributos_presentes:
                return []
            return [str(value) for value in entry[attribute_name].values]

        def _raw_first_value(attribute_name: str):
            """
            Como ``_single_value``, pero SIN forzar ``str(...)`` sobre el resultado: se usa
            unicamente para ``modifyTimestamp``, donde interesa preservar el ``datetime`` que
            ``ldap3`` ya devuelve parseado (ver :func:`_format_ldap_timestamp`) en lugar de
            convertirlo prematuramente a texto.
            """
            if attribute_name not in atributos_presentes:
                return None
            values = entry[attribute_name].values
            return values[0] if values else None

        username_value = _single_value(attrs.username) or ""
        display_name_value = _single_value(attrs.display_name) or username_value
        email_value = _single_value(attrs.email)
        member_of_dns = _multi_value(attrs.member_of)

        # "LdapUser.attributes": valores ACTUALES de los atributos editables
        # por autoservicio (ldap.self_service_editable_attributes) MAS el
        # atributo de nombre de usuario y el de nombre para mostrar (por
        # ejemplo "uid" y "cn"), aunque estos dos ultimos NO figuren en la
        # lista de editables -- de ahi que se fijen explicitamente despues
        # del bucle, con el valor ya calculado arriba (que ademas aplica el
        # "or username_value" de reserva para display_name_value), en lugar
        # de recalcularlos con "_single_value" de forma independiente. Se
        # añade tambien "modifyTimestamp" (de solo lectura, formateado como
        # "dd/mm/aa hh:mm:ss" con _format_ldap_timestamp), aunque tampoco
        # forme parte de la lista de editables.
        atributos_actuales: dict[str, str | None] = {
            attr_name: _single_value(attr_name)
            for attr_name in self._config.self_service_editable_attributes
        }
        atributos_actuales[attrs.username] = username_value
        atributos_actuales[attrs.display_name] = display_name_value
        atributos_actuales[_MODIFY_TIMESTAMP_ATTRIBUTE] = _format_ldap_timestamp(
            _raw_first_value(_MODIFY_TIMESTAMP_ATTRIBUTE)
        )

        return LdapUser(
            dn=str(entry.entry_dn),
            username=username_value,
            display_name=display_name_value,
            email=email_value,
            member_of=member_of_dns,
            attributes=atributos_actuales,
        )

    # ------------------------------------------------------------------
    # API publica del servicio
    # ------------------------------------------------------------------

    def authenticate(self, username: str, password: str) -> LdapUser:
        """
        Autentica a un usuario contra el directorio LDAP mediante el flujo de
        doble bind descrito en el docstring del modulo.

        Args:
            username: Nombre de usuario a autenticar.
            password: Contrasena en claro proporcionada por el usuario.

        Returns:
            El :class:`LdapUser` correspondiente si la autenticacion tiene
            exito.

        Raises:
            LdapAuthenticationError: si el usuario no existe en el
                directorio, si la contrasena esta vacia (para evitar binds
                anonimos accidentales, que muchos servidores LDAP aceptan
                como validos), o si el servidor rechaza el bind con esas
                credenciales.
            LdapConnectionError: si no se puede completar la operacion por un
                problema de comunicacion con el directorio (servidor caido,
                timeout, fallo de STARTTLS, etc.), incluyendo fallos del bind
                de la cuenta de servicio usada para la busqueda previa.
        """
        if not password:
            # Una contrasena vacia no debe llegar nunca a intentarse contra
            # el servidor LDAP: numerosos servidores interpretan un bind con
            # password vacia como un "bind anonimo" exitoso, lo cual seria un
            # bypass de autenticacion.
            raise LdapAuthenticationError(
                f"No se ha proporcionado contrasena para el usuario '{username}'."
            )

        service_connection = self._get_service_connection()
        entry = self._search_user_entry(service_connection, username)
        if entry is None:
            raise LdapAuthenticationError(
                f"El usuario '{username}' no existe en el directorio LDAP."
            )

        user = self._entry_to_ldap_user(entry)

        # Paso critico del flujo de doble bind: se abre una conexion
        # COMPLETAMENTE NUEVA (nunca la de servicio) para probar la
        # contrasena del usuario final contra su DN real.
        user_connection = self._build_connection(user.dn, password)
        try:
            bind_ok = self._open_and_bind(user_connection)
        except LDAPException as exc:
            raise LdapConnectionError(
                f"Error de comunicacion al validar las credenciales del usuario '{username}': {exc}"
            ) from exc
        finally:
            try:
                user_connection.unbind()
            except LDAPException:
                pass

        if not bind_ok:
            raise LdapAuthenticationError(
                f"Credenciales invalidas para el usuario '{username}'."
            )

        return user

    def get_user(self, username: str) -> LdapUser | None:
        """
        Busca un usuario en el directorio LDAP sin validar ninguna
        contrasena (usa unicamente la conexion de servicio).

        Args:
            username: Nombre de usuario a buscar.

        Returns:
            El :class:`LdapUser` encontrado, o ``None`` si no existe ningun
            usuario que cumpla ``config.user_search_filter`` bajo
            ``config.user_search_base``.

        Raises:
            LdapConnectionError: si la busqueda falla por un problema de
                comunicacion con el directorio.
        """
        service_connection = self._get_service_connection()
        entry = self._search_user_entry(service_connection, username)
        if entry is None:
            return None
        return self._entry_to_ldap_user(entry)

    def get_user_photo(self, username: str) -> bytes | None:
        """
        Devuelve el contenido binario (formato JPEG) de la foto de perfil de ``username``
        (atributo LDAP ``jpegPhoto``), o ``None`` si el usuario no existe en el directorio o
        existe pero no tiene ninguna foto configurada -- ambos casos se tratan igual, porque
        para quien consume este metodo (``GET /api/v1/auth/me/photo``, ver
        ``app.routers.profile``) el resultado practico es el mismo: no hay nada que mostrar.

        A diferencia de :meth:`get_user`, NO usa la lista de atributos habitual de
        :meth:`_search_user_entry`: ``jpegPhoto`` se solicita explicitamente mediante el
        parametro ``extra_attributes``, precisamente para que ninguna OTRA busqueda de usuario
        (login, consulta de grupos, ``GET /me``, etc.) pague el coste de transferir esta foto,
        potencialmente voluminosa, cuando no la necesita.

        Se usa ``entry[...].raw_values`` (los valores SIN procesar, tal cual los devuelve el
        servidor) en lugar de ``entry[...].values`` (que ``ldap3`` normalmente formatea segun el
        esquema del atributo): para ``jpegPhoto``, ambos deberian coincidir siempre que el
        ``Server`` conozca el esquema (ver ``_build_server_pool``, que usa ``get_info=ALL``), ya
        que la sintaxis JPEG esta mapeada a un formateador que tambien devuelve ``bytes``: se
        prefiere ``raw_values`` por robustez, para no depender de esa deteccion de esquema en un
        dato binario donde una conversion incorrecta (por ejemplo, a texto) corromperia la
        imagen.

        Args:
            username: Nombre de usuario cuya foto se consulta.

        Returns:
            El contenido de la foto como ``bytes``, o ``None`` si no hay nada que devolver.

        Raises:
            LdapConnectionError: si la busqueda falla por un problema de comunicacion con el
                directorio.
        """
        service_connection = self._get_service_connection()
        entry = self._search_user_entry(
            service_connection, username, extra_attributes=[_PHOTO_ATTRIBUTE]
        )
        if entry is None or _PHOTO_ATTRIBUTE not in entry.entry_attributes:
            return None

        raw_values = entry[_PHOTO_ATTRIBUTE].raw_values
        return bytes(raw_values[0]) if raw_values else None

    def get_user_by_email(self, email: str, email_attribute: str) -> LdapUser | None:
        """
        Busca en el directorio un usuario cuyo atributo de correo (configurable, ver
        ``security.password_reset.email_attribute``) coincida con ``email``, usando la conexion
        de servicio.

        Pensado UNICAMENTE para ``POST /api/v1/auth/password-reset/request`` (ver
        ``app.routers.password_reset``): a diferencia de :meth:`get_user`/
        :meth:`_search_user_entry` (que filtran por el atributo de nombre de usuario aplicando
        la plantilla completa ``user_search_filter``, parametrizada especificamente para
        ``{username}``), este metodo construye un filtro de igualdad simple sobre el atributo de
        correo indicado, ya que ``user_search_filter`` no es aplicable a una busqueda por un
        atributo arbitrario.

        Comparacion case-insensitive
        -----------------------------
        No se normaliza ``email`` (mayusculas/minusculas) en el propio codigo porque no hace
        falta: el atributo ``mail`` (y, en general, los atributos de tipo texto de los esquemas
        LDAP estandar) usa por definicion una regla de comparacion ``caseIgnoreMatch``/
        ``caseIgnoreIA5Match`` (RFC 4519), asi que el propio servidor LDAP ya realiza la
        comparacion sin distinguir mayusculas de minusculas para un filtro de igualdad normal.

        Seguridad: escapado del filtro
        --------------------------------
        El valor de ``email`` se escapa con ``escape_filter_chars`` (``ldap3.utils.conv``, RFC
        4515) antes de insertarlo en el filtro, para evitar inyeccion de filtros LDAP (ver el
        mismo tratamiento, y su justificacion completa, en :meth:`_search_user_entry`).

        Args:
            email: Direccion de correo a buscar.
            email_attribute: Nombre del atributo LDAP donde buscar (en crudo, por ejemplo
                ``"mail"``).

        Returns:
            El :class:`LdapUser` encontrado, o ``None`` si ningun usuario tiene ese correo.

        Raises:
            LdapConnectionError: si la busqueda falla por un problema de comunicacion con el
                directorio.
        """
        service_connection = self._get_service_connection()
        search_filter = f"({email_attribute}={escape_filter_chars(email)})"

        attrs = self._config.attributes
        requested_attributes = list(
            dict.fromkeys(
                [
                    attrs.username,
                    attrs.display_name,
                    attrs.email,
                    attrs.member_of,
                    _MODIFY_TIMESTAMP_ATTRIBUTE,
                    *self._config.self_service_editable_attributes,
                ]
            )
        )

        try:
            found = service_connection.search(
                search_base=self._config.user_search_base,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=requested_attributes,
            )
        except LDAPException as exc:
            raise LdapConnectionError(
                f"Error al buscar un usuario por email en el directorio LDAP: {exc}"
            ) from exc

        if not found or not service_connection.entries:
            return None

        return self._entry_to_ldap_user(service_connection.entries[0])

    def get_user_groups(self, username: str) -> list[str]:
        """
        Obtiene los nombres (CN) de los grupos a los que pertenece un
        usuario.

        A diferencia de ``LdapUser.member_of`` (que contiene los DNs
        completos de los grupos), este metodo devuelve unicamente el primer
        componente "cn=" de cada DN, que es habitualmente el nombre corto del
        grupo (por ejemplo, de
        ``"cn=administradores,ou=groups,dc=midominio,dc=local"`` se extrae
        ``"administradores"``).

        Args:
            username: Nombre de usuario cuyos grupos se quieren consultar.

        Returns:
            Lista de nombres de grupo (CN). Lista vacia si el usuario no
            existe o no pertenece a ningun grupo.

        Raises:
            LdapConnectionError: si la busqueda falla por un problema de
                comunicacion con el directorio.
        """
        user = self.get_user(username)
        if user is None:
            return []
        return [self._extract_cn(group_dn) for group_dn in user.member_of]

    @staticmethod
    def _extract_cn(dn: str) -> str:
        """
        Extrae el valor del primer componente ``cn=`` de un DN de grupo.

        Se trata de un parseo simple, no de un analizador RFC 4514 completo:
        toma el primer componente separado por comas y, si su nombre de
        atributo es ``cn`` (sin distinguir mayusculas/minusculas), devuelve
        el valor tras el signo ``=``. Es suficiente para el caso habitual de
        DNs de grupos de estilo ``inetOrgPerson``/``groupOfNames``, donde el
        RDN del grupo es siempre ``cn=<nombre>``.

        Args:
            dn: Distinguished Name completo del grupo, por ejemplo
                ``"cn=administradores,ou=groups,dc=midominio,dc=local"``.

        Returns:
            El nombre del grupo (valor de ``cn``) si el primer componente del
            DN es efectivamente un ``cn=...``; en caso contrario, se devuelve
            el DN completo sin modificar, como mejor alternativa disponible.
        """
        primer_componente = dn.split(",", 1)[0].strip()
        if "=" in primer_componente:
            attribute_name, _separator, attribute_value = primer_componente.partition("=")
            if attribute_name.strip().lower() == "cn":
                return attribute_value.strip()
        return dn

    # ------------------------------------------------------------------
    # Autoservicio de perfil: bind como el propio usuario (SI modifica)
    # ------------------------------------------------------------------

    # Codigos de resultado LDAP (ver ``ldap3.core.results.RESULT_CODES``) que se interpretan
    # como "el servidor no soporta o no reconoce la operacion extendida RFC 3062 de cambio de
    # contrasena", y que por tanto disparan el fallback a MODIFY_REPLACE sobre 'userPassword' en
    # lugar de traducirse en un error definitivo: operationsError y protocolError son lo que
    # devuelven distintos servidores/implementaciones ante un OID de operacion extendida que no
    # reconocen, y unavailableCriticalExtension es el codigo pensado explicitamente para una
    # extension no disponible.
    _UNSUPPORTED_EXTENDED_OPERATION_RESULT_CODES = frozenset({1, 2, 12})

    # Codigo de resultado LDAP 'insufficientAccessRights': el servidor ha entendido la operacion
    # pero la rechaza porque las ACL vigentes no permiten al usuario (autenticado con su propio
    # bind) realizarla.
    _INSUFFICIENT_ACCESS_RESULT_CODE = 50

    # Codigo de resultado LDAP 'constraintViolation': usado habitualmente por overlays de
    # politica de contrasenas (por ejemplo 'ppolicy' en OpenLDAP) para rechazar una contrasena
    # nueva que no cumple los requisitos configurados en el propio directorio.
    _PASSWORD_POLICY_RESULT_CODE = 19

    def _bind_as_user(self, username: str, password: str) -> tuple[str, Connection]:
        """
        Localiza el DN de ``username`` (con la conexion de servicio, solo para la busqueda) y
        abre despues una conexion COMPLETAMENTE NUEVA, independiente de la de servicio, con bind
        como ese mismo usuario y ``password``.

        Es el primer paso, comun, de las dos operaciones de autoservicio de este servicio
        (:meth:`change_password` y :meth:`update_user_attributes`): ambas necesitan, antes de
        modificar nada, comprobar que la contrasena actual proporcionada es correcta Y quedarse
        con una conexion ya vinculada como el propio usuario, que sera la que realice la
        modificacion (nunca la de servicio). A diferencia de :meth:`authenticate`, esta conexion
        NO se cierra dentro de este metodo: el llamador es responsable de usarla para su
        operacion concreta y cerrarla despues, tanto si tiene exito como si falla.

        Args:
            username: Nombre de usuario que solicita la operacion de autoservicio.
            password: Contrasena LDAP actual proporcionada por el usuario.

        Returns:
            Tupla ``(dn, connection)``: el DN completo del usuario y una ``Connection`` de
            ``ldap3`` con el bind ya realizado con exito como ese usuario.

        Raises:
            LdapAuthenticationError: si no se proporciona contrasena, el usuario no existe en el
                directorio, o el servidor rechaza el bind con ``password`` (contrasena actual
                incorrecta).
            LdapConnectionError: si falla la busqueda previa del DN, o hay un problema de
                comunicacion al intentar el bind de usuario.
        """
        if not password:
            # Igual que en authenticate(): una contrasena vacia nunca debe llegar a intentarse
            # contra el servidor, para evitar un bind anonimo interpretado como exitoso.
            raise LdapAuthenticationError(
                f"No se ha proporcionado la contrasena actual del usuario '{username}'."
            )

        service_connection = self._get_service_connection()
        entry = self._search_user_entry(service_connection, username)
        if entry is None:
            raise LdapAuthenticationError(
                f"El usuario '{username}' no existe en el directorio LDAP."
            )

        user_dn = str(entry.entry_dn)

        user_connection = self._build_connection(user_dn, password)
        try:
            bind_ok = self._open_and_bind(user_connection)
        except LDAPException as exc:
            raise LdapConnectionError(
                "Error de comunicacion al validar la contrasena actual del usuario "
                f"'{username}': {exc}"
            ) from exc

        if not bind_ok:
            try:
                user_connection.unbind()
            except LDAPException:
                pass
            raise LdapAuthenticationError(
                f"La contrasena actual proporcionada para '{username}' no es correcta."
            )

        return user_dn, user_connection

    def _raise_for_password_result(self, result: dict | None) -> None:
        """
        Traduce un ``connection.result`` no exitoso de una operacion de cambio de contrasena
        (tanto la extendida RFC 3062 como el fallback MODIFY_REPLACE) en la excepcion apropiada.

        No hace nada si el resultado es de exito (``result['result'] == 0``).

        Args:
            result: Diccionario ``connection.result`` tras la operacion.

        Raises:
            LdapPermissionError: si el codigo de resultado es
                ``insufficientAccessRights``.
            LdapPasswordPolicyError: si el codigo de resultado es
                ``constraintViolation`` (tipicamente una politica de contrasenas del servidor,
                por ejemplo un overlay ``ppolicy``).
            LdapConnectionError: para cualquier otro codigo de resultado no exitoso.
        """
        result = result or {}
        result_code = result.get("result")
        if result_code == 0:
            return

        message = result.get("message") or result.get("description") or "Error desconocido."

        if result_code == self._INSUFFICIENT_ACCESS_RESULT_CODE:
            raise LdapPermissionError(
                f"El directorio LDAP rechazo el cambio de contrasena por permisos "
                f"insuficientes: {message}"
            )

        if result_code == self._PASSWORD_POLICY_RESULT_CODE:
            raise LdapPasswordPolicyError(message)

        raise LdapConnectionError(f"El directorio LDAP rechazo el cambio de contrasena: {message}")

    def _try_rfc3062_password_change(
        self, connection: Connection, dn: str, old_password: str | None, new_password: str
    ) -> bool:
        """
        Intenta el cambio de contrasena mediante la operacion extendida de RFC 3062 ("Password
        Modify Extended Operation"), expuesta por ``ldap3`` como
        ``connection.extend.standard.modify_password``.

        Args:
            connection: Conexion con bind ya realizado (como el propio usuario en
                :meth:`change_password`, o como una cuenta de servicio con permiso de escritura
                sobre ``userPassword`` de terceros en :meth:`reset_password_as_service`).
            dn: DN completo del usuario cuya contrasena se cambia.
            old_password: Contrasena actual, si se conoce (se envia tambien como parte de la
                propia operacion extendida, como exige RFC 3062 para un cambio de contrasena
                normal). ``None`` cuando quien realiza el cambio es una cuenta de servicio con
                privilegios administrativos que no necesita conocerla (reseteo, no autoservicio):
                RFC 3062 contempla explicitamente omitir ``old_password`` en ese caso.
            new_password: Nueva contrasena, en texto claro (RFC 3062 viaja siempre por una
                conexion ya cifrada -LDAPS/STARTTLS- por lo que enviarla en claro dentro de la
                propia operacion extendida es el mecanismo estandar).

        Returns:
            ``True`` si el servidor soporta la operacion y el cambio se ha realizado con exito.
            ``False`` UNICAMENTE si el servidor no soporta o no reconoce esta extension (para
            que el llamador aplique el fallback de ``MODIFY_REPLACE``); cualquier otro rechazo
            se traduce directamente en la excepcion correspondiente, sin llegar a devolver
            ``False``.

        Raises:
            LdapPermissionError: si el servidor soporta la operacion pero la rechaza por
                permisos insuficientes.
            LdapPasswordPolicyError: si el servidor soporta la operacion pero rechaza la nueva
                contrasena por su politica de contrasenas.
            LdapConnectionError: para cualquier otro fallo no relacionado con "operacion no
                soportada".
        """
        try:
            connection.extend.standard.modify_password(
                user=dn, old_password=old_password, new_password=new_password
            )
        except LDAPException:
            # ldap3 puede detectar, sin llegar siquiera a contactar con el servidor, que la
            # extension RFC 3062 no figura en la lista de extensiones soportadas anunciada por
            # el propio servidor (LDAPExtensionError, subclase de LDAPException). Se trata
            # exactamente igual que un resultado "operacion no soportada": fallback.
            return False

        result = connection.result or {}
        result_code = result.get("result")

        if result_code == 0:
            return True

        if result_code in self._UNSUPPORTED_EXTENDED_OPERATION_RESULT_CODES:
            return False

        self._raise_for_password_result(result)
        return False  # pragma: no cover - _raise_for_password_result siempre lanza antes de esto

    def _fallback_modify_password(self, connection: Connection, dn: str, new_password: str) -> None:
        """
        Cambia la contrasena de ``dn`` mediante un ``MODIFY_REPLACE`` convencional del atributo
        ``userPassword``, usado como fallback cuando el servidor no soporta la operacion
        extendida RFC 3062 (ver :meth:`_try_rfc3062_password_change`).

        El valor enviado NUNCA es la contrasena en texto claro: se calcula un hash ``{SSHA}``
        (salted SHA-1) con ``ldap3.utils.hashed.hashed(HASHED_SALTED_SHA, new_password)``. La
        practica totalidad de esquemas ``userPassword`` (incluido el de OpenLDAP) reconocen el
        prefijo ``{SSHA}`` y almacenan el valor tal cual, sin necesidad de que el servidor vuelva
        a hashearlo; enviar la contrasena en claro dentro de un MODIFY_REPLACE, aunque muchos
        servidores tambien la hashean automaticamente al recibirla, no ofrece esa garantia de
        forma portable entre implementaciones.

        Args:
            connection: Conexion con bind ya realizado como el propio usuario.
            dn: DN completo del usuario cuya contrasena se cambia.
            new_password: Nueva contrasena, en texto claro (se hashea antes de enviarla).

        Raises:
            LdapPermissionError: si el MODIFY_REPLACE es rechazado por permisos insuficientes.
            LdapPasswordPolicyError: si el MODIFY_REPLACE es rechazado por la politica de
                contrasenas del servidor.
            LdapConnectionError: para cualquier otro fallo de comunicacion o de proceso.
        """
        hashed_password = hashed(HASHED_SALTED_SHA, new_password)

        try:
            connection.modify(dn, {"userPassword": [(MODIFY_REPLACE, [hashed_password])]})
        except LDAPException as exc:
            raise LdapConnectionError(
                f"Error de comunicacion al cambiar la contrasena mediante MODIFY_REPLACE: {exc}"
            ) from exc

        self._raise_for_password_result(connection.result)

    def change_password(self, username: str, old_password: str, new_password: str) -> None:
        """
        Cambia la contrasena de ``username`` en el directorio LDAP mediante un bind como el
        PROPIO usuario (nunca con la cuenta de servicio), de forma que sean las ACL de
        autoservicio del propio directorio las que en ultima instancia autoricen o rechacen el
        cambio.

        Patron RFC 3062 + fallback a MODIFY_REPLACE
        ----------------------------------------------
        Se intenta primero la operacion extendida de cambio de contrasena definida en RFC 3062
        ("Password Modify Extended Operation", expuesta por ``ldap3`` como
        ``connection.extend.standard.modify_password``): es el mecanismo estandar y preferible,
        ya que permite al servidor aplicar directamente su propia politica de contrasenas
        (longitud, historico, complejidad, caducidad, etc., por ejemplo mediante el overlay
        ``ppolicy`` de OpenLDAP) en el mismo paso.

        No todos los servidores LDAP (ni todas las configuraciones de un mismo servidor)
        soportan esta extension. Cuando ``ldap3`` detecta que no esta soportada (bien porque la
        propia libreria lanza una excepcion al comprobar la lista de extensiones anunciadas por
        el servidor, bien porque el servidor devuelve un resultado no exitoso relacionado con
        "operacion no soportada"), se hace un FALLBACK a un ``MODIFY_REPLACE`` convencional
        sobre el atributo ``userPassword``, enviando como valor un hash ``{SSHA}`` (salted
        SHA-1) en lugar de la contrasena en texto plano.

        Por que bind como el propio usuario (y no con la cuenta de servicio)
        --------------------------------------------------------------------
        A diferencia de :meth:`authenticate` (que solo COMPRUEBA credenciales y nunca modifica
        nada), aqui la conexion resultante se usa para ESCRIBIR en el directorio. Si se
        reutilizara la conexion de servicio (que normalmente tiene permisos amplios de
        lectura/escritura sobre todo el arbol), la propia API se convertiria de facto en la
        autoridad que decide si un cambio de contrasena es valido, delegando en su codigo un
        criterio que pertenece al directorio. Al hacer bind como el propio usuario, son las ACL
        de autoservicio configuradas en el servidor LDAP (tipicamente algo como "un usuario
        puede modificar su propio atributo userPassword, y ningun otro") las que autorizan o
        rechazan la operacion; la API se limita a proporcionar el canal, nunca a arrogarse el
        criterio de autorizacion.

        Args:
            username: Nombre de usuario que solicita el cambio.
            old_password: Contrasena LDAP actual del usuario; se usa tanto para el bind como el
                propio usuario como, si el servidor soporta RFC 3062, como parte de la propia
                operacion extendida.
            new_password: Nueva contrasena deseada, en texto claro.

        Raises:
            LdapAuthenticationError: si el usuario no existe o ``old_password`` no es correcta
                (el bind como el propio usuario es rechazado).
            LdapPermissionError: si el directorio acepta el bind pero rechaza la operacion de
                cambio de contrasena por permisos insuficientes (ACL de autoservicio), tanto en
                el intento RFC 3062 como en el fallback MODIFY_REPLACE.
            LdapPasswordPolicyError: si el directorio rechaza la nueva contrasena por no cumplir
                su propia politica de contrasenas; el mensaje del servidor se incluye en la
                excepcion.
            LdapConnectionError: para cualquier otro fallo de comunicacion o de proceso no
                cubierto por los casos anteriores.
        """
        user_dn, user_connection = self._bind_as_user(username, old_password)

        try:
            soportado = self._try_rfc3062_password_change(
                user_connection, user_dn, old_password, new_password
            )
            if not soportado:
                self._fallback_modify_password(user_connection, user_dn, new_password)
        finally:
            try:
                user_connection.unbind()
            except LDAPException:
                pass

    def reset_password_as_service(self, username: str, new_password: str) -> None:
        """
        Fuerza el cambio de contrasena de ``username`` usando la cuenta de servicio (NUNCA
        bind como el propio usuario), pensado UNICAMENTE para el flujo de restablecimiento por
        email (``POST /api/v1/auth/password-reset/confirm``, ver
        ``app.services.password_reset_service``), donde por definicion el usuario NO tiene (o
        no recuerda) su contrasena actual, asi que el patron de "bind como el propio usuario"
        de :meth:`change_password` no es aplicable.

        Diferencia clave con :meth:`change_password`
        -------------------------------------------------
        ``change_password`` delega la autorizacion en las ACL de autoservicio del propio
        directorio (bind como el usuario: "un usuario puede cambiar su propia contrasena").
        Este metodo, en cambio, ASUME que la autorizacion para el reseteo YA se ha verificado en
        una capa anterior (la validez del token de un solo uso, comprobada por
        ``PasswordResetService`` ANTES de llamar aqui) y usa una cuenta de servicio con permiso
        de escritura administrativo sobre ``userPassword`` de OTROS usuarios -- un privilegio
        mucho mayor que el de la cuenta de busqueda habitual (``ldap.bind_dn``), por lo que se
        usa preferentemente ``ldap.password_reset_bind_dn``/``password_reset_bind_password`` si
        estan configurados (cuenta de servicio DEDICADA, con el minimo privilegio necesario para
        esto), cayendo de vuelta en ``bind_dn``/``bind_password`` si no. Ver docs/LDAP.md y
        docs/SECURITY.md para el razonamiento completo.

        El resto del flujo (RFC 3062 con fallback a ``MODIFY_REPLACE``, interpretacion de
        codigos de resultado LDAP) es identico a :meth:`change_password`; la unica
        diferencia real es que aqui ``old_password`` se omite (``None``) al invocar la
        operacion extendida RFC 3062: el propio RFC contempla que una cuenta con privilegios
        administrativos puede resetear la contrasena de otro usuario sin conocer la anterior.

        Args:
            username: Nombre de usuario cuya contrasena se va a resetear. Se busca su DN con la
                conexion de servicio habitual (busqueda, no requiere privilegios especiales).
            new_password: Nueva contrasena deseada, en texto claro.

        Raises:
            LdapAuthenticationError: si ``username`` no existe en el directorio.
            LdapPermissionError: si la cuenta de servicio de reseteo no tiene permisos
                suficientes sobre ``userPassword`` de ese usuario (revisar su configuracion en
                el directorio: ver docs/LDAP.md).
            LdapPasswordPolicyError: si el directorio rechaza la nueva contrasena por su propia
                politica de contrasenas.
            LdapConnectionError: para cualquier otro fallo de comunicacion o de proceso, incluido
                el fallo del propio bind de la cuenta de servicio de reseteo (por ejemplo, si
                ``password_reset_bind_password`` esta mal configurada).
        """
        service_connection = self._get_service_connection()
        entry = self._search_user_entry(service_connection, username)
        if entry is None:
            raise LdapAuthenticationError(
                f"El usuario '{username}' no existe en el directorio LDAP."
            )
        user_dn = str(entry.entry_dn)

        reset_bind_dn = self._config.password_reset_bind_dn or self._config.bind_dn
        reset_bind_password = (
            self._config.password_reset_bind_password or self._config.bind_password
        )

        reset_connection = self._build_connection(reset_bind_dn, reset_bind_password)
        try:
            bind_ok = self._open_and_bind(reset_connection)
        except LDAPException as exc:
            raise LdapConnectionError(
                "Error de comunicacion al autenticar la cuenta de servicio de "
                f"restablecimiento de contrasena: {exc}"
            ) from exc

        if not bind_ok:
            raise LdapConnectionError(
                "El directorio LDAP rechazo el bind de la cuenta de servicio de "
                "restablecimiento de contrasena (ldap.password_reset_bind_dn / bind_dn). "
                "Revise su configuracion."
            )

        try:
            soportado = self._try_rfc3062_password_change(
                reset_connection, user_dn, None, new_password
            )
            if not soportado:
                self._fallback_modify_password(reset_connection, user_dn, new_password)
        finally:
            try:
                reset_connection.unbind()
            except LDAPException:
                pass

    def update_user_attributes(
        self, username: str, old_password: str, attributes: dict[str, str]
    ) -> None:
        """
        Modifica uno o mas atributos propios de ``username`` en el directorio LDAP, mediante
        bind como el PROPIO usuario (nunca con la cuenta de servicio) -- exactamente el mismo
        patron, y la misma justificacion, que en :meth:`change_password` (ver su docstring para
        el detalle completo de por que se hace bind como el propio usuario en vez de con la
        cuenta de servicio).

        Todos los atributos solicitados se modifican en una UNICA llamada a
        ``connection.modify()`` (una unica operacion LDAP, atomica desde el punto de vista del
        servidor), en lugar de una llamada independiente por atributo, de forma que el resultado
        sea todo-o-nada: o se aplican todos los cambios solicitados, o no se aplica ninguno.

        La validacion de que las claves de ``attributes`` estan permitidas (lista blanca de
        ``ldap.self_service_editable_attributes`` y la red de seguridad de atributos siempre
        prohibidos) es responsabilidad del router que invoca este metodo
        (``app.routers.profile``), no de este metodo: ``LdapService`` se limita a ejecutar la
        modificacion solicitada, confiando en que la capa superior ya ha filtrado las claves.

        Args:
            username: Nombre de usuario que solicita la modificacion.
            old_password: Contrasena LDAP actual del usuario, usada para el bind como el propio
                usuario.
            attributes: Diccionario ``{nombre_atributo: nuevo_valor}`` a aplicar.

        Raises:
            LdapAuthenticationError: si el usuario no existe o ``old_password`` no es correcta.
            LdapPermissionError: si el directorio rechaza la modificacion por permisos
                insuficientes (ACL de autoservicio).
            LdapConnectionError: para cualquier otro fallo, incluyendo violaciones de esquema
                propias de LDAP (por ejemplo, el error ``notAllowedOnRDN`` si se intenta
                modificar un atributo que forma parte del RDN del usuario, tipicamente ``cn`` en
                esquemas donde el RDN no es ``uid=...``; ver docs/LDAP.md).
        """
        user_dn, user_connection = self._bind_as_user(username, old_password)

        try:
            changes = {
                attribute_name: [(MODIFY_REPLACE, [value])]
                for attribute_name, value in attributes.items()
            }
            try:
                user_connection.modify(user_dn, changes)
            except LDAPException as exc:
                raise LdapConnectionError(
                    f"Error de comunicacion al modificar los atributos del usuario "
                    f"'{username}': {exc}"
                ) from exc

            result = user_connection.result or {}
            result_code = result.get("result")
            if result_code != 0:
                message = result.get("message") or result.get("description") or "Error desconocido."
                if result_code == self._INSUFFICIENT_ACCESS_RESULT_CODE:
                    raise LdapPermissionError(
                        f"El directorio LDAP rechazo la modificacion de atributos por permisos "
                        f"insuficientes: {message}"
                    )
                raise LdapConnectionError(
                    f"El directorio LDAP rechazo la modificacion de atributos: {message}"
                )
        finally:
            try:
                user_connection.unbind()
            except LDAPException:
                pass

    def update_user_photo(self, username: str, old_password: str, photo: bytes) -> None:
        """
        Reemplaza la foto de perfil de ``username`` (atributo LDAP binario ``jpegPhoto``) en el
        directorio, mediante bind como el PROPIO usuario -- exactamente el mismo patron que
        :meth:`update_user_attributes` (ver su docstring para el detalle completo), del que esta
        version es deliberadamente una copia casi literal, pero para un UNICO atributo binario
        en lugar de un diccionario de atributos de texto: se mantienen separados, en lugar de
        generalizar :meth:`update_user_attributes` para aceptar tambien valores ``bytes``, porque
        ``jpegPhoto`` no pasa por la misma validacion de lista blanca (no forma parte de
        ``ldap.self_service_editable_attributes``, ver ``app.config.PROHIBITED_SELF_SERVICE_
        ATTRIBUTES``) ni por el mismo esquema de peticion (``multipart/form-data`` con un
        fichero, no JSON) en el router que lo invoca.

        La validacion del contenido de ``photo`` (tamano maximo, cabecera JPEG valida) es
        responsabilidad del router que invoca este metodo (``app.routers.profile``), no de este
        metodo: igual que en ``update_user_attributes``, ``LdapService`` se limita a ejecutar la
        modificacion solicitada.

        Args:
            username: Nombre de usuario que solicita la modificacion.
            old_password: Contrasena LDAP actual del usuario, usada para el bind como el propio
                usuario.
            photo: Contenido de la nueva foto, en formato JPEG, como ``bytes``.

        Raises:
            LdapAuthenticationError: si el usuario no existe o ``old_password`` no es correcta.
            LdapPermissionError: si el directorio rechaza la modificacion por permisos
                insuficientes (ACL de autoservicio).
            LdapConnectionError: para cualquier otro fallo de comunicacion o de proceso.
        """
        user_dn, user_connection = self._bind_as_user(username, old_password)

        try:
            try:
                user_connection.modify(user_dn, {_PHOTO_ATTRIBUTE: [(MODIFY_REPLACE, [photo])]})
            except LDAPException as exc:
                raise LdapConnectionError(
                    f"Error de comunicacion al modificar la foto de perfil del usuario "
                    f"'{username}': {exc}"
                ) from exc

            result = user_connection.result or {}
            result_code = result.get("result")
            if result_code != 0:
                message = result.get("message") or result.get("description") or "Error desconocido."
                if result_code == self._INSUFFICIENT_ACCESS_RESULT_CODE:
                    raise LdapPermissionError(
                        f"El directorio LDAP rechazo la modificacion de la foto de perfil por "
                        f"permisos insuficientes: {message}"
                    )
                raise LdapConnectionError(
                    f"El directorio LDAP rechazo la modificacion de la foto de perfil: {message}"
                )
        finally:
            try:
                user_connection.unbind()
            except LDAPException:
                pass
