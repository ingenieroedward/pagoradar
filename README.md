# pagoradar

Lee los **avisos de pago que te mandan los bancos por correo** (Nequi Negocios, Nequi,
Bancolombia, Lulo bank, BBVA), comprueba que sean **auténticos** y le avisa a tus apps con un **webhook
firmado**: "entró un pago de $25.000 de Ana María Pérez por Bre-B a las 10:22".

Sirve para cualquier proyecto: una rifa, una tienda, un sistema de reservas. Todo se configura desde
un **panel web** (con contraseña y código de 2 pasos): cada proyecto es una **app** con su webhook y
sus API keys, y cada cuenta bancaria es una **cuenta receptora** con su propia dirección. Tus apps
nunca tocan tu correo.

Y funciona como **pasarela**: tu app crea un **cobro** (`POST /v1/charges`), manda a su cliente a la
**página de pago** de pagoradar y recibe `charge.paid` cuando el banco confirma. Sin comisiones: el
dinero llega directo a tu cuenta por Bre-B.

```
Banco ──correo──▶ tu Gmail ──filtro de reenvío──▶ pagos-xxxx@pagos.tudominio.com
                                                         │  Cloudflare Email Routing
                                                         ▼
                                              Worker "pagoradar-email"  (no lee ni guarda nada)
                                                         │  POST /ingest, firmado
                                                         ▼
                                     pagoradar (Dokploy): DKIM ✔ · dueño ✔ · lee el aviso
                                                         │  webhook firmado (con reintentos)
                                                         ▼
                                                 tus apps (Ibirifas, …)
```

## ¿Por qué no se puede engañar con un correo falso?

Cada aviso pasa por tres filtros antes de contar como pago:

1. **Firma DKIM del banco.** El correo debe venir firmado por el dominio del banco
   (`nequi.com.co`, `notificacionesbancolombia.com`, `lulobank.com`, `bbva.com`…) y el remitente debe ser de ese mismo dominio.
   La firma tiene que cubrir **todo** el cuerpo (se rechaza `l=`) y la cabecera `To`. Si alguien
   escribe "Recibiste $1.000.000" desde otro lado, o cambia una cifra de un aviso real, la firma
   no cuadra y se rechaza. El reenvío de Gmail conserva la firma original, por eso funciona.
2. **Que sea para ti.** El `To` firmado debe ser uno de tus correos (`ownerEmails`). Así, un aviso
   **real** de la cuenta de otra persona (por ejemplo, alguien que reenvía el suyo) no cuenta.
3. **Que se entienda.** Un lector por banco saca monto, pagador, banco de origen, referencia y
   fecha. Las ventas que no están "Aprobada" no cuentan.

Además: cada aviso se registra una sola vez (por número de transacción o Message-ID), aunque llegue
dos veces.

**Qué se guarda:** solo los datos del pago (monto, nombre del pagador, banco, referencia, fecha).
El correo completo **no** se guarda. Los correos rechazados quedan 7 días (remitente, asunto y
motivo; el texto solo si era un aviso real del banco con un formato que no entendimos, para poder
arreglar el lector). Los pagos se borran a los `RETENTION_DAYS` días (180 por defecto).

## Bancos soportados

| `bank`           | Correo                                   | Lo que se lee |
|------------------|------------------------------------------|---------------|
| `nequi_negocios` | "Detalle de tu venta por Bre-B"          | monto, estado, fecha, pagador, banco, referencia, número de transacción, método (QR/llave) |
| `nequi`          | "¡Recibiste plata por Bre-B!"            | monto, pagador, banco de origen, fecha |
| `bancolombia`    | "Alertas y Notificaciones" (transferencia o pago recibido, a cuenta o llave) | monto, pagador, cuenta (`*1234`), llave, fecha |
| `lulo`           | "¡Recibiste plata por Bre-B!" (cuenta personal de Lulo bank) | monto, pagador, cuenta que recibe (`*1234`), número de transacción, fecha |
| `bbva`           | "Recibiste dinero en tu cuenta a través de Bre-B." (`notificacionesbreb@bbva.com`) | monto, pagador, cuenta que recibe (`*1234`), tipo de llave, código de operación, fecha |

Montos en cualquier formato (`$ 100`, `100.000`, `$4,000.00`); fechas en hora de Colombia.
¿Otro banco o un formato nuevo? Ver "Agregar un banco".

## 1. Desplegar en Dokploy

1. Dokploy → *Create Service* → **Docker Compose** → este repositorio (rama `main`).
2. *Environment* (ver `.env.example`). Solo lo que no puede vivir en la base de datos:

   | Variable | Qué es |
   |---|---|
   | `INGEST_SECRET` | Secreto compartido con el Worker. `openssl rand -hex 32` |
   | `MASTER_KEY` | Cifra en la base de datos los secretos de webhook y de 2 pasos. `openssl rand -hex 32`. **Guárdala.** |
   | `PUBLIC_URL` | `https://pagoradar.tudominio.com` (cookies seguras y enlaces) |
   | `INBOUND_DOMAIN` | Dominio de las direcciones de recepción, ej. `pagos.tudominio.com` (el primero; agrega más en **Ajustes → Dominios**) |
   | `SETUP_TOKEN` | Opcional: token para crear el primer administrador |
   | `REDIRECT_HOSTS` | Opcional: dominios viejos de pagoradar, separados por coma (ver "Si cambias de dominio") |

3. *Domains*: `pagoradar.tudominio.com` → servicio `pagoradar`, puerto **3000**, HTTPS.
4. Deploy. En los logs aparece `No hay administrador. Créalo en: https://…/setup?token=…`: ábrelo,
   crea tu usuario (correo + contraseña) y configura el **código de 2 pasos** con Google
   Authenticator, Microsoft Authenticator, 1Password o similar.
5. Respaldo del volumen `pagoradar-data` (como las otras apps) y un monitor de UptimeRobot a `/health`.

### Datos y volumen

Todo (administradores, apps, cuentas, pagos) vive en `/app/data/pagoradar.db`, en el volumen Docker
llamado exactamente **`pagoradar-data`** (nombre fijo en `docker-compose.yml`, así redesplegar o
cambiar el nombre del proyecto en Dokploy no crea uno nuevo). Si al arrancar el log dice
`AVISO: base de datos nueva` y ya tenías datos, o el panel vuelve a pedir el primer administrador,
**no lo crees todavía**: tus datos están en otro volumen. Para recuperarlos, en la terminal del servidor:

```sh
# 1. Ver qué volumen tiene los datos (el que tenga pagoradar.db más grande / más antiguo)
for v in $(docker volume ls -q | grep -i pagoradar); do echo "== $v"; docker run --rm -v "$v":/d alpine ls -la /d; done
# 2. Detén pagoradar en Dokploy (Stop) y copia ese volumen al de nombre fijo
docker run --rm -v VOLUMEN_VIEJO:/from -v pagoradar-data:/to alpine sh -c 'rm -f /to/pagoradar.db*; cp -a /from/. /to/ && chown -R 1000:1000 /to'
# 3. Deploy de nuevo: el log ya no dice "No hay administrador"
```

(`chown 1000:1000`: pagoradar corre como el usuario `node` y necesita poder escribir en la carpeta.)

Si el servicio se creó como **Application** (no Docker Compose), el `docker-compose.yml` no aplica: agrega en
*Advanced → Volumes* un **Volume Mount** `pagoradar-data` → `/app/data`. Sin él, los datos viven dentro del
contenedor y se borran en cada despliegue.

Los volúmenes viejos se pueden borrar (`docker volume rm …`) cuando confirmes que todo está bien.

### Actualizar desde la primera versión (`PAGORADAR_SOURCES`)

Agrega `MASTER_KEY`, `PUBLIC_URL` e `INBOUND_DOMAIN` y redespliega **sin quitar**
`PAGORADAR_SOURCES`: al arrancar, cada fuente se importa a la base de datos como una **app** (mismo id,
misma URL y secreto de webhook, misma API key) con su **cuenta receptora** (misma dirección), y los
pagos guardados quedan unidos a ella. Tus apps no notan nada. Desde ahí todo se edita en el panel y
la variable se puede borrar (se ignora).

## El panel

| Sección | Para qué |
|---|---|
| **Inicio** | Lo recibido hoy y en 7 días, cuentas esperando, entregas fallidas, últimos pagos |
| **Apps** | Cada proyecto (Ibirifas, otro SaaS…): URL del webhook, secreto para verificar la firma (mostrar / cambiar), **evento de prueba**, **API keys** (se muestran una sola vez y se pueden revocar), sus cuentas y el historial de **entregas** con **Reintentar** |
| **Cuentas** | Cada cuenta bancaria que reenvía sus avisos: dirección generada sola, correos dueños, bancos, "referencia externa" (`tenantRef`), **guía paso a paso** para el Gmail del dueño con el **código de confirmación de Gmail** en pantalla, estado (*Esperando primer aviso* → *Activa*), **probar un aviso (.eml)**, desactivar |
| **Pagos** | Buscar por app, cuenta, banco, pagador o referencia y fechas; descargar CSV |
| **Cobros** | Lo que le pides a un cliente, con su estado. **Nuevo cobro** crea uno sin programar y da el enlace de pago para copiar o enviar por WhatsApp |
| **Correos rechazados** | Lo que llegó y no contó como pago, con el motivo (7 días) |
| **Ajustes** | **Dominios de recepción** (cada uno con su guía de Cloudflare y el secreto de su Worker), días que se guardan los pagos, **personas con acceso** (administradores y clientes), registro de cambios |

**Seguridad del panel:** contraseña (scrypt) + código de 2 pasos obligatorio para todos (un código no
sirve dos veces), **passkeys** opcionales, bloqueo tras intentos fallidos, sesiones de 12 h en cookie `HttpOnly` +
`SameSite=Strict` (+ `Secure` con HTTPS), token CSRF en cada formulario, se rechazan envíos desde otros
sitios, cabeceras CSP / `X-Frame-Options`, y un **registro de cambios** de quién hizo qué. Los
secretos de webhook y de 2 pasos se guardan **cifrados** con `MASTER_KEY`; las API keys, solo su huella.
Otra persona entra con un enlace de invitación de un solo uso: elige su contraseña y configura sus 2 pasos.

**¿Olvidaste la contraseña (o perdiste el código de 2 pasos)?** pagoradar no envía correos, así que se recupera
desde el servidor: en Dokploy → el servicio → **Terminal**, corre `npm run reset-access -- tu@correo.com`. Imprime
un enlace de un solo uso (vence en 7 días) para elegir una contraseña nueva y configurar de nuevo los 2 pasos; la
contraseña anterior deja de servir. Queda en el registro de cambios. Sirve para cualquier persona del panel.


**Passkeys:** en **Mi cuenta → Passkeys**, con tu código de 2 pasos actual, agregas una passkey (Face ID, huella,
Windows Hello, 1Password…). Después entras con **Entrar con passkey**, sin correo, contraseña ni código: el
dispositivo verifica que eres tú, y como la passkey está atada a este sitio, no sirve en una página falsa. La
contraseña y el código siguen funcionando, por si pierdes el dispositivo. Si alguien pierde uno, un
administrador le quita sus passkeys desde **Permisos**.

**Acceso para clientes:** en **Ajustes → Personas con acceso** agrega a alguien como **Cliente**: sale un
**enlace de invitación** para enviarle (sirve una vez, vence en 7 días y se puede generar otro). Luego, en
**Permisos**, elige para cada app **Ver** (pagos, cobros, cuentas, CSV) o **Gestionar** (además crear y
editar cuentas, URL del webhook, secreto, API keys, crear y cancelar cobros y asociar pagos). Un cliente solo ve sus
apps; no ve Ajustes, dominios, otras personas ni el registro de cambios, y no puede apagar sus apps (eso lo haces
tú). Elige su contraseña con el enlace y configura su código de 2 pasos, como un administrador.

**Clientes que crean sus apps:** en **Permisos** marca **Puede crear apps** y pon un límite (5 por defecto). El
cliente crea apps desde **Apps**, queda con **Gestionar** en cada una y nadie más las ve (solo tú). El límite
cuenta solo las apps que él crea, no las que le asignes, así que puedes seguir dándole apps existentes y subirle el
límite cuando lo necesite. Si desmarcas la casilla, ya no crea más, pero conserva las suyas.

**Webhooks de clientes:** cuando un cliente pone o cambia la URL del webhook, debe ser una dirección pública
(nada de `localhost`, IPs privadas ni nombres que apunten a ellas) y se vuelve a revisar en cada envío, para que
nadie use pagoradar para tocar la red interna del servidor. Las URLs que pone un administrador pueden ser internas
(por ejemplo otro servicio del mismo Dokploy).

**Dominios y clientes:** un dominio marcado "Todas las apps" también sirve para las apps que creen los clientes.
Si un dominio es de un cliente tuyo (su Cloudflare), en **Dominios** limítalo a sus apps.

**App instalable (PWA):** en el celular, abre el panel y elige "Agregar a la pantalla de inicio" (Android:
⋮ → Instalar app; iPhone: Compartir → Agregar a inicio). Abre a pantalla completa con su ícono y accesos
directos a Pagos, Cobros y Cuentas. El service worker solo guarda estilos e íconos; las páginas con pagos
siempre vienen del servidor y, sin conexión, se muestra un aviso.

## 2. Cloudflare: recibir correo y pasarlo al Worker

> Se usa un **subdominio** (`pagos.tudominio.com`) para no tocar el correo del dominio principal.

1. **Worker**: Cloudflare → *Workers & Pages* → *Create* → *Hello World* → nombre
   `pagoradar-email` → *Edit code*: pega `worker/src/index.js` → *Deploy*.
   - *Settings → Variables and Secrets*: `PAGORADAR_URL` = `https://pagoradar.tudominio.com`
     (texto) e `INGEST_SECRET` = el mismo de Dokploy (**Secret**).
   - Opcional `FALLBACK_FORWARD`: un correo verificado que recibe el aviso si pagoradar está caído.
2. **Email Routing** de tu dominio → *Settings* → **Subdomains → Add subdomain** `pagos`.
3. *Routing rules* → **Catch-all address** → acción **Send to a Worker** → `pagoradar-email`.
   Con el catch-all, cada cuenta nueva que crees en el panel funciona al instante, sin tocar
   Cloudflare. (Las reglas por dirección que ya tengas siguen sirviendo.)

### Más dominios, o la cuenta de Cloudflare de un cliente

**Ajustes → Dominios → Agregar dominio** (ej. `pagos.cliente.com`) y elige en qué **cuenta de Cloudflare**
está. La página del dominio trae la guía para copiar.

- **En tu cuenta** (lo más simple): tu Worker de siempre, con el `INGEST_SECRET` del servidor, sirve para
  todos tus dominios. Por cada dominio nuevo solo activas Email Routing (y el subdominio) y creas la regla
  catch-all hacia `pagoradar-email`.
- **En la cuenta de un cliente**: esa cuenta necesita **un Worker, una sola vez**, para todos sus dominios. La
  guía trae el código del Worker para descargar y sus `PAGORADAR_URL` e `INGEST_SECRET`. Cada cuenta de
  Cloudflare ajena tiene **su propio secreto**, y su Worker solo puede entregar correos de los dominios de esa
  cuenta. Si se filtra, lo cambias en la página de cualquiera de sus dominios sin tocar las demás cuentas.

En **Quién lo puede usar** eliges si el dominio es para todas las apps o solo para algunas (por ejemplo, el
dominio de un cliente solo para su app). Al crear una cuenta, en el panel o por API (`domain`), se elige
entre los dominios permitidos; sin elegir, se usa el **dominio de la app**.

**Dominio por app:** en la página de cada app, **Dominio de las cuentas nuevas** elige dónde reciben sus cuentas
cuando no se pide uno (en el panel, "El de la app"; por API, sin `domain`). Sin elegirlo se usa el
**predeterminado**, y lo mismo si después ese dominio se borra o deja de estar permitido para la app. Las cuentas
que ya existen no cambian de dirección y siguen funcionando aunque cambies los permisos del dominio.

## 3. Por cada cuenta receptora

En el panel: **Cuentas → Nueva cuenta** (app, nombre, el Gmail donde el banco avisa, bancos). La
página de la cuenta trae la guía con todo para copiar:

1. En ese Gmail: **Reenvío y correo POP/IMAP → Agregar una dirección de reenvío** con la dirección
   de la cuenta.
2. El **código de confirmación** de Gmail aparece solo en la página de la cuenta (se actualiza sola).
   Deja marcado "Inhabilitar reenvío".
3. Un **filtro** con los remitentes de los bancos elegidos (la página te da el texto) → **Reenviarlo a**
   la dirección.
4. Un pago pequeño de prueba: con el primer aviso válido la cuenta pasa a **Activa**.

**¿El banco avisa a un correo de Yahoo?** Yahoo solo reenvía con **Yahoo Mail Plus** (de pago) y no tiene filtros
de reenvío: reenvía todo el buzón. En Yahoo Mail → *Más configuraciones → Buzones →* el buzón principal → *Reenvío*,
pon la dirección de la cuenta y **Verificar**. El código o el enlace de Yahoo aparece en la página de la cuenta,
como el de Gmail (y llega `account.confirmation_code`); si Yahoo no trae ninguno que se pueda leer, el texto completo
queda en **Correos**. Solo se lee así el correo que Yahoo mismo (sus remitentes de sistema, firmados por Yahoo) le
escribe a la dirección de la cuenta; los demás correos del buzón, incluidos los códigos de inicio de sesión de
Yahoo del dueño, se descartan sin guardar su contenido. Pon el correo de Yahoo como correo
dueño de la cuenta y haz un pago de prueba: el aviso cuenta solo si la firma del banco llega intacta.

**Si una cuenta deja de recibir avisos:** cada cuenta tiene un plazo (7 días por defecto; 1 a 30 días o nunca,
en **Configuración de la cuenta**). Pasado ese plazo sin un aviso válido aparece **Sin avisos** en la cuenta y en
**Inicio**, y tu app recibe `account.silent`, una vez por silencio. Inicio también avisa si llegó un aviso real
del banco que no se pudo leer, porque ese pago no quedó registrado. No se envían correos.

¿Un aviso que no se entiende o se rechaza? Súbelo en **Probar un aviso (.eml)** de la cuenta (en
Gmail, ⋮ → *Descargar mensaje*) o mira el motivo en **Correos**. Motivos: `dkim_failed` (sin firma
válida), `weak_signature`, `not_a_bank`, `not_owner` (aviso de otra cuenta), `unrecognized` (formato
nuevo), `not_approved`, `unknown_address`, `account_disabled`, `ambiguous_headers`. Las verificaciones de reenvío
(`gmail_forwarding_confirmation`, `yahoo_forwarding_confirmation`) también quedan en **Correos**.

## Para tus apps

> **Documentación completa para desarrolladores:** abre `/docs` en tu pagoradar
> (ej. `https://pagoradar.tudominio.com/docs`): inicio rápido, cuentas, cobros, pagos, webhooks
> con verificación de firma en Node/Python/PHP, SDK y guías. También está en el panel (Documentación).

### Webhook

`POST` a la URL del webhook de la app, `Content-Type: application/json`:

```json
{
  "id": "evt_mg7x2k1a9f3c…",
  "type": "payment.received",
  "createdAt": "2026-10-01T15:22:55.120Z",
  "source": "ibirifas",
  "data": {
    "id": "pay_mg7x2k1a9f3c…",
    "source": "ibirifas",
    "bank": "nequi_negocios",
    "method": "breb_qr",
    "methodText": "QR Negocios Bre-B",
    "amount": 25000,
    "amountCents": 2500000,
    "currency": "COP",
    "payerName": "Ana Maria Perez Lopez",
    "payerNameNormalized": "ANA MARIA PEREZ LOPEZ",
    "payerBank": "Banco Uno",
    "reference": "M00000001",
    "transactionId": "a1b2c3…",
    "accountHint": null,
    "paidAt": "2026-10-01T15:22:53.000Z",
    "receivedAt": "2026-10-01T15:22:55.118Z",
    "accountId": "acc_k3m9x2p7q4wz",
    "account": { "id": "acc_k3m9x2p7q4wz", "name": "Nequi Negocios de Ana", "tenantRef": "org_42" }
  }
}
```

- `type`:
  - `payment.received`: un pago (en `data`; `data.account.tenantRef` dice de cuál de tus clientes es);
  - `payment.test`: el evento de prueba (no lo tomes como pago real);
  - `account.confirmation_code`: llegó el código de Gmail (o Yahoo) de una cuenta (`data.code`, `data.link`),
    para mostrárselo a tu cliente;
  - `account.activated`: llegó el primer aviso válido de una cuenta;
  - `account.silent`: una cuenta activa lleva demasiado sin avisos válidos (`data.lastEmailAt`, `data.silentAfterHours`);
  - `charge.paid` / `charge.expired`: un cobro se pagó o venció (ver "Cobros"). En `payment.received`,
    `data.charge` (`{ id, reference }` o `null`) dice si ese pago saldó un cobro.
- `method`: `breb_qr`, `breb`, `transfer` u `other`. `accountHint`: la cuenta que recibió (`*0000`)
  cuando el banco la dice.
- Cabeceras: `Pagoradar-Event-Id` (el mismo `id`; úsalo para no procesar dos veces) y
  `Pagoradar-Signature: t=<unix>,v1=<hex>`, donde `v1 = HMAC-SHA256(secret, "<t>.<cuerpo>")`.
- Responde **2xx** para confirmar. Si no, se reintenta a los 30 s, 2 min, 10 min, 30 min, 1 h,
  3 h, 6 h, 12 h y 24 h.

Verificar la firma (Node):

```js
import { createHmac, timingSafeEqual } from "node:crypto";

export function verifyPagoradar(secret, header, rawBody, toleranceSec = 300) {
  const parts = Object.fromEntries(String(header).split(",").map((p) => p.trim().split("=", 2)));
  const t = Number(parts.t);
  if (!t || !parts.v1 || Math.abs(Date.now() / 1000 - t) > toleranceSec) return false;
  const expected = Buffer.from(createHmac("sha256", secret).update(`${t}.${rawBody}`).digest("hex"));
  const given = Buffer.from(parts.v1);
  return expected.length === given.length && timingSafeEqual(expected, given);
}
```

Usa el **cuerpo crudo** (antes de `JSON.parse`). Con el SDK es `constructEvent(rawBody, header, secret)`.

### Cobros (pasarela)

Tu app pide un valor a su cliente y pagoradar lo reconoce solo cuando llega el aviso del banco:

```
tu app ──POST /v1/charges──▶ pagoradar  →  { amount: 25001, checkoutUrl: "https://pagoradar…/c/chg_…" }
cliente ──abre checkoutUrl──▶ ve el valor exacto, la llave Bre-B y "Esperando tu pago…"
cliente ──paga 25.001 por Bre-B──▶ banco ──aviso──▶ pagoradar ──charge.paid──▶ tu app
                                   la página dice "¡Pago recibido!" y vuelve a tu returnUrl
```

**Valor único:** cada cobro abierto de una cuenta tiene un valor distinto: lo pedido **más** 1 a 999
pesos (`uniqueAmount: "up"`, por defecto), **menos** (`"down"`, un pequeño descuento) o exacto
(`"off"`; entonces, si hay varios iguales, decide `payerName`). Con `up` y `down` nunca se usa el valor
redondo, así un pago de $25.000 que no es de ningún cobro no salda nada por error. El aviso que trae exactamente
ese valor, hecho mientras el cobro estaba abierto, lo paga (`match: "exact"`).

**Ejemplo:** Ana y Luis deben $25.000 a la misma cuenta. Ana recibe un cobro de $25.001 y Luis uno de
$25.002. Cuando llega el aviso de $25.001, pagoradar busca en esa cuenta un cobro con ese valor exacto,
abierto (o vencido hace poco) y cuyo periodo incluya la hora del pago (±5 minutos): solo el de Ana cumple,
así que queda `paid` y tu app recibe `payment.received` y `charge.paid`. El de Luis sigue abierto. Si no
quedan valores libres (hasta 999 por monto), crear el cobro responde `409` hasta que venzan otros.

**Si el cliente paga el valor redondo** ($25.000 en vez de $25.001): si en esa cuenta hay **un solo**
cobro abierto que pidió $25.000, se paga igual (`match: "approximate"`, `paidAmount: 25000`). Si hay
varios, decide el titular esperado (`payerName`); si aun así no se puede saber, no se adivina: el pago
llega como `payment.received` sin cobro y se asocia a mano, desde el panel (**Pagos → Asociar a un
cobro**, que muestra los cobros de esa cuenta del valor más parecido al menos) o por API
(`match: "manual"`). Nunca se aprueba un cobro equivocado.

| | |
|---|---|
| `POST /v1/charges` | `{ "account": "acc_…", "amount": 25000, "description": "Pedido 123", "reference": "order-123", "expiresInMinutes": 30, "returnUrl": "https://tutienda.com/gracias", "metadata": {…} }` → `201` con el cobro |
| `GET /v1/charges?status=&reference=&account=&tenantRef=` | Los cobros de la app (`{ charges, total }`) |
| `GET /v1/charges/<id>` | Uno: `status` `pending` → `paid` / `expired` / `canceled`, `paymentId`, `paidAt` |
| `POST /v1/charges/<id>/cancel` | Lo cancela (solo si está pendiente) y libera su valor |
| `POST /v1/charges/<id>/pay` | `{ "paymentId": "pay_…" }`: asociar a mano un pago que llegó con otro valor (también a un cobro vencido o cancelado) |

- En vez de `account` puedes mandar `tenantRef`: usa la cuenta de ese cliente (si varias lo comparten, la
  más reciente activa).
- **Valor exacto:** `"uniqueAmount": "off"` pide justo `amount` (`adjustment: 0`). Entonces cualquier pago
  de ese valor a la cuenta mientras está abierto lo salda, aunque sea de otra persona; con varios cobros
  iguales decide `payerName`, y si no se puede saber se asocia a mano. Manda `payerName` siempre que lo sepas.
- **Varias cuentas por app:** una app puede tener todas las cuentas receptoras que quieras, por ejemplo una
  por sucursal, cada una con su cuenta bancaria, su `tenantRef` y su llave. Cada cobro va a la cuenta que
  indiques y cada evento trae `data.account`. El valor único se reparte por cuenta.
- `amount` en pesos enteros; `expiresInMinutes` de 5 a 10080 (30 por defecto). `reference` es tu id
  de pedido: única por app, y crear otra vez con la misma devuelve el mismo cobro (reintentos seguros).
- El cobro trae `amount` (lo que debe pagar), `baseAmount` (lo pedido), `adjustment`, `checkoutUrl`
  y `payTo` (`key`, `holder`, `banks`); ya pagado, `match` y `paidAmount` (lo que trajo el pago). Mientras
  está pendiente trae `qr` (`{ text, includesAmount }`): el texto del QR de Bre-B para dibujarlo en tu app,
  con el valor si la cuenta lo tiene encendido. Es `null` si la cuenta no tiene un QR que se pudo leer. Solo
  en las respuestas de la API, no en los eventos.
- **QR:** cada cobro tiene en el panel el **QR de su enlace**, para cobrar en persona. En **Configuración de la
  cuenta → QR de Bre-B** subes el QR de tu banco y aparece en la página de pago; el cliente lo escanea y escribe el
  valor. **QR con el valor:** si se puede leer el texto del QR que subes, pagoradar genera uno que ya trae el valor, sin
  decimales y sin marca de un solo uso. Funcionó en Nu, Nequi y Daviplata; aún falta Bancolombia, y quien no pueda
  escanearlo paga con la llave, que sigue en la página. Se puede apagar en la cuenta. Solo funciona si el texto del
  QR es del formato de pagos EMVCo.
- **Página de pago** (`/c/<id>`, pública, sin datos privados): valor con botón Copiar, la **llave
  Bre-B** y el titular de la cuenta (`payKey` / `payHolder`, desde el panel o
  `PATCH /v1/accounts/<id>`), cuenta regresiva y el estado, que se actualiza solo. Al pagarse vuelve a
  `returnUrl`. Puedes no usarla y mostrar tú `amount` y `payTo`.
- `charge.paid` trae el cobro y `data.payment`; `data.late: true` si el aviso llegó justo después de
  vencer (el valor de un cobro vencido queda reservado 30 min por eso). `charge.expired` al vencer
  (a más tardar unos 15 s después de `expiresAt`); en los 30 min siguientes aún puede llegar `charge.paid`
  con `late: true`. **Cancelar no envía evento**, ni por API ni desde el panel: la respuesta de
  `/cancel` ya es el cobro `canceled`.
- En el panel, **Cobros** lista todos con su estado y permite cancelarlos. Con **Nuevo cobro** creas uno sin
  programar (cuenta con llave Bre-B, valor, valor único, vencimiento) y envías el enlace por WhatsApp o lo copias. Si la app
  tiene webhook, también recibe `charge.paid` o `charge.expired`.

### SDK (Node)

Un solo archivo sin dependencias, con tipos para TypeScript: `sdk/pagoradar.js` y
`sdk/pagoradar.d.ts`. Cópialo a tu proyecto (o `npm i github:ingenieroedward/pagoradar` e
`import … from "pagoradar/sdk"`).

```js
import { Pagoradar, constructEvent } from "./pagoradar.js";

const pr = new Pagoradar({ apiKey: process.env.PAGORADAR_API_KEY, baseUrl: "https://pagoradar.tudominio.com" });
const charge = await pr.charges.create({ tenantRef: "org_42", amount: 25000, reference: "order-123", returnUrl: "https://tutienda.com/gracias" });
// → redirige a charge.checkoutUrl

// En tu webhook (cuerpo crudo):
const event = constructEvent(rawBody, req.headers["pagoradar-signature"], process.env.PAGORADAR_WEBHOOK_SECRET);
if (event.type === "charge.paid") await markOrderPaid(event.data.reference);
```

También `pr.accounts.create/list/get/update/remove`, `pr.accounts.qr.get/set/remove`, `pr.domains.list`, `pr.charges.list/get/cancel/pay`,
`pr.payments.list` y `pr.webhooks.test`. Los errores son `PagoradarError` con `status`.

### Cuentas receptoras por API (para tus clientes)

Si tu app es un SaaS (por ejemplo, cada organizador de Ibirifas cobra con su propia cuenta), tu app
crea la cuenta receptora de cada cliente y le muestra las instrucciones; el cliente nunca entra a
pagoradar. Todas con `Authorization: Bearer <API key de la app>`:

| | |
|---|---|
| `GET /v1/domains` | Los dominios donde la app puede crear cuentas (`{ domains: [{ name, default }] }`; `default` es el que se usa sin `domain`: el de la app, o el predeterminado) |
| `POST /v1/accounts` | `{ "name": "Tienda de Ana", "ownerEmails": ["ana@gmail.com"], "banks": ["nequi_negocios"], "tenantRef": "org_42" }` (opcional `"domain"`) → `201` con la cuenta |
| `GET /v1/accounts?tenantRef=org_42` | Las cuentas de la app (o de un cliente) |
| `GET /v1/accounts/<id>` | Una cuenta: `status` (`pending` → `active`, o `disabled`), `confirmationCode` / `confirmationLink` de Gmail, `lastPaymentAt`… |
| `PATCH /v1/accounts/<id>` | Cambiar `name`, `ownerEmails`, `banks`, `tenantRef`, `payKey`, `payHolder`, `silentAfterHours` o `active` |
| `DELETE /v1/accounts/<id>` | La elimina; si ya tiene pagos, solo la desactiva |
| `GET /v1/accounts/<id>/qr` | El QR de Bre-B de la cuenta: `{ image, payload, amountFormat, readable }` |
| `PUT /v1/accounts/<id>/qr` | `{ "image": "<base64 o data URI, PNG/JPG, hasta 300 KB>", "payload": "<texto del QR>", "amountFormat": "keep" }`: subir o cambiar el QR. Todo opcional (al menos uno); una imagen nueva sin `payload` borra el texto anterior |
| `DELETE /v1/accounts/<id>/qr` | Quitar el QR |

La cuenta trae `address` y `setup` (`forwardTo` y `gmailFilterFrom`, el texto para el filtro de
Gmail): con eso tu app arma la guía para su cliente. Los eventos `account.confirmation_code` y
`account.activated` te avisan cuándo mostrar el código y cuándo quedó lista. `banks` es opcional
(todos por defecto); `tenantRef` llega en cada pago (`data.account.tenantRef`) para saber de qué
cliente es. Una app solo ve sus propias cuentas.

### Validar por titular y monto (sin cobros)

Si tu sistema no crea cobros y ya sabe qué espera ("Ana María Pérez paga $25.000"), valida tú cada
`payment.received`: misma cuenta (`data.account`), mismo `amount`, mismo titular y `paidAt` dentro de la ventana.
Para el titular usa `payerNameNormalized` (mayúsculas, sin tildes, ñ → N, sin signos) y la regla de pagoradar:
al menos dos palabras en común (una si un nombre tiene una sola) y todas las del nombre más corto. Guarda el `id`
del pago para que nunca valide dos cosas, y si un pago encaja con dos esperas, revísalo a mano. El titular es el de
la cuenta que pagó (puede ser un familiar). Guía completa con código en `/docs#guia-titular-monto`.

### API de respaldo

Por si un webhook se perdió: `GET /v1/payments?since=<ISO>&limit=100` (opcional `&account=<id>` o
`&tenantRef=<id>`) con
`Authorization: Bearer <API key de la app>` → `{ "payments": [...], "next": "<receivedAt del último>" }`,
en orden de llegada. Pide de nuevo con `since=next` hasta que venga vacío.

## Agregar un banco

1. Consigue un aviso real (`.eml`: en Gmail, ⋮ → *Descargar mensaje*).
   ¿Ya llegan a pagoradar y salen rechazados (*No viene de un banco soportado*)? En **Ajustes →
   Agregar un banco** pon el dominio del remitente (por ejemplo `bbva.com`): los próximos avisos de
   ese dominio guardan el texto completo y un resumen de las firmas DKIM (dominio, si cubren el `To`
   y el cuerpo entero) en **Correos → Ver texto**, por 7 días. Con eso se escribe el lector sin
   `.eml`. Bórralo de Ajustes cuando termines.
2. Crea `src/parsers/<banco>.js` con `id`, `name`, `dkimDomains` (los dominios que firman),
   `matches(text)` y `parse(text)` (mira `nequi.js`). Agrégalo en `src/parsers/index.js`.
3. Prueba con `npm run check-email -- aviso.eml tu@correo` y agrega una prueba en
   `test/parsers.test.js` con datos **inventados** (nunca subas avisos reales al repo:
   `*.eml` está en `.gitignore`).

## Desarrollo

```bash
npm install
npm test        # lectores, DKIM con llaves de prueba, servidor + webhooks + Worker de punta a punta
INGEST_SECRET=$(openssl rand -hex 32) MASTER_KEY=$(openssl rand -hex 32) INBOUND_DOMAIN=pagos.localhost npm start
# y abre el enlace /setup?token=… que aparece en la consola
```

Para probar passkeys en local, abre el panel en `http://localhost:3000` (con una IP como `127.0.0.1`, el navegador no las permite).

Node 22 (usa `node:sqlite`, sin dependencias nativas). Dependencias: `mailauth` (DKIM), `postal-mime`
(leer el correo) y `qrcode` (el QR del código de 2 pasos). El CI corre las pruebas y además construye y
arranca la imagen de Docker.

## Si cambias de dominio

- **La dirección que recibe** (`pagos-…@pagos.edwsystem.com`) puede quedarse igual aunque tus apps
  cambien de dominio: nadie la ve y así no hay que tocar los filtros de Gmail.
- Si cambias **el dominio de pagoradar**: en Dokploy → *Domains* **agrega** el nuevo sin quitar el viejo, pon
  `PUBLIC_URL` con el nuevo y `REDIRECT_HOSTS` con el viejo (ej. `pagoradar.edwsystem.com`). En el dominio viejo, el
  panel y `/docs` redirigen al nuevo, mientras que la API (`/v1`), `/ingest` (el Worker) y los enlaces de pago ya
  enviados (`/c/…`) siguen respondiendo ahí: tus apps y el Worker no se rompen y los cambias (`baseUrl`,
  `PAGORADAR_URL`) cuando quieras. Las **passkeys** quedan atadas al dominio anterior y dejan de servir: entra con tu
  contraseña y código, y agrégalas de nuevo. `PUBLIC_URL` debe ser la dirección con la que abres el panel.
- Si cambias **el dominio de una app**: en el panel, **Apps → la app → URL del webhook**. Sin redesplegar.
- Si cambias **el dominio de recepción**: agrégalo en **Ajustes → Dominios**, configura su Email Routing
  (subdominio + catch-all hacia el Worker) y hazlo **predeterminado** (aplica a las cuentas nuevas). Las cuentas que
  ya existen conservan su dirección; para moverlas, crea cuentas nuevas y repite en cada Gmail la
  dirección de reenvío (con su código) y el filtro.
