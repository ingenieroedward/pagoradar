import { BANK_IDS, gmailFilterFor } from "./parsers/index.js";
import { rateLimiter, readBody, sendJson } from "./http.js";
import { chargeDTO, createCharge, expireCharges, payManually } from "./charges.js";
import { deliverDue, makeEvent, queueEvent } from "./webhooks.js";
import { isEmvQr, qrForCharge } from "./emvqr.js";

const MAX_ACCOUNTS_PER_APP = 5000;
const createLimit = rateLimiter(60, 3600_000);
const chargeLimit = rateLimiter(2000, 3600_000);
const CHARGE_STATUSES = ["pending", "paid", "expired", "canceled"];
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

/** An account as the API returns it: everything the app needs to guide its customer through the setup. */
export function accountDTO(a) {
  return {
    id: a.id,
    name: a.name,
    address: a.address,
    ownerEmails: a.ownerEmails,
    banks: a.banks,
    tenantRef: a.tenantRef,
    status: a.status,
    confirmationCode: a.confirmationCode,
    confirmationLink: a.confirmationLink,
    confirmationAt: a.confirmationAt,
    lastEmailAt: a.lastEmailAt,
    lastPaymentAt: a.lastPaymentAt,
    payKey: a.payKey,
    payHolder: a.payHolder,
    silent: a.silent,
    silentAfterHours: a.silentAfterHours,
    createdAt: a.createdAt,
    setup: { forwardTo: a.address, gmailFilterFrom: gmailFilterFor(a.banks) },
  };
}

/**
 * The domain a new account of `appId` gets its address in: `requested` if the app may use it, otherwise the
 * default domain (or the first one the app may use). Returns { domain } or { error }.
 */
export function chooseDomain(store, appId, requested) {
  const allowed = store.domains.forApp(appId);
  if (requested) {
    const name = String(requested).trim().toLowerCase();
    return allowed.some((d) => d.name === name) ? { domain: name } : { error: `domain: esta app no puede usar ${name}. Opciones: ${allowed.map((d) => d.name).join(", ") || "ninguna"}` };
  }
  if (allowed.length === 0) return { error: "No hay dominio de recepción para esta app" };
  return { domain: appDefaultDomain(store, appId, allowed) };
}

/**
 * Where an app's new accounts receive when none is asked for: the app's own choice while it may still use it (the
 * domain may have been removed, or limited to other apps, since), otherwise the default domain. Null when it has none.
 */
export function appDefaultDomain(store, appId, allowed = store.domains.forApp(appId)) {
  const chosen = store.apps.get(appId)?.defaultDomain;
  return (allowed.find((d) => d.name === chosen) ?? allowed[0])?.name ?? null;
}

async function readJson(req, max = 16 * 1024) {
  const body = await readBody(req, max);
  if (body === null) return { error: "Cuerpo demasiado grande" };
  if (!body.length) return { value: {} };
  try {
    const value = JSON.parse(body.toString("utf8"));
    return value && typeof value === "object" && !Array.isArray(value) ? { value } : { error: "Se esperaba un objeto JSON" };
  } catch {
    return { error: "JSON inválido" };
  }
}

/** The same limit as uploading it in the panel. */
const MAX_QR_BYTES = 300 * 1024;
export const QR_FORMATS = ["keep", "plain", "decimal"];

/** An account's QR as the API shows it; `image` is a data URI, like the panel embeds it. */
function qrDTO(qr) {
  return {
    image: qr?.image ?? null,
    payload: qr?.payload ?? null,
    amountFormat: qr?.payload ? (qr.amountFormat ?? null) : null,
    readable: isEmvQr(qr?.payload),
  };
}

/**
 * PUT /v1/accounts/:id/qr. `image`: PNG or JPEG, base64 or a data URI, told apart by its bytes (never SVG: the
 * checkout page is public). `payload`: the text inside the QR (this side can't read images). Same rules as the panel:
 * a new image without text drops the old text, so customers are never shown a QR that was replaced; the first
 * readable text gets the amount ("keep") unless the app says otherwise.
 */
function qrFields(input, current) {
  const fail = (error, status = 400) => ({ error, status });
  const out = {};
  if (input.image === undefined && input.payload === undefined && input.amountFormat === undefined) {
    return fail("Manda image, payload o amountFormat");
  }
  if (input.image !== undefined) {
    if (typeof input.image !== "string" || !input.image) return fail("image: la imagen en base64 (o data URI), PNG o JPG");
    const b64 = input.image.replace(/^data:image\/(?:png|jpe?g);base64,/i, "").replace(/\s/g, "");
    if (!/^[A-Za-z0-9+/]+=*$/.test(b64)) return fail("image: base64 inválido");
    const bytes = Buffer.from(b64, "base64");
    if (bytes.length > MAX_QR_BYTES) return fail("La imagen pesa demasiado: máximo 300 KB.", 413);
    const isPng = bytes.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
    const isJpeg = bytes.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]));
    if (!isPng && !isJpeg) return fail("image: solo PNG o JPG");
    out.image = `data:image/${isPng ? "png" : "jpeg"};base64,${bytes.toString("base64")}`;
  }
  if (input.payload !== undefined && input.payload !== null && input.payload !== "") {
    if (typeof input.payload !== "string" || !isEmvQr(input.payload.trim())) return fail("payload: no es un QR de pagos válido (EMVCo); revisa que esté completo");
    out.payload = input.payload.trim();
  } else if (input.payload !== undefined || out.image !== undefined) {
    out.payload = null;
  }
  const payload = out.payload !== undefined ? out.payload : (current?.payload ?? null);
  if (input.amountFormat !== undefined) {
    if (input.amountFormat !== null && !QR_FORMATS.includes(input.amountFormat)) return fail(`amountFormat: ${QR_FORMATS.join(", ")} o null`);
    if (input.amountFormat && !payload) return fail("amountFormat: para incluir el valor, primero manda payload");
    out.amountFormat = input.amountFormat;
  } else if (!payload) {
    out.amountFormat = null;
  } else if (out.payload && !current?.payload) {
    out.amountFormat = "keep";
  }
  return { value: out };
}

/** Validates the editable fields; `partial` for PATCH (only what was sent). */
function accountFields(input, { partial = false } = {}) {
  const out = {};
  if (!partial || input.name !== undefined) {
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name || name.length > 60) return { error: "name: texto de 1 a 60 caracteres" };
    out.name = name;
  }
  if (!partial || input.ownerEmails !== undefined) {
    const emails = Array.isArray(input.ownerEmails) ? [...new Set(input.ownerEmails.map((e) => String(e).trim().toLowerCase()))] : [];
    if (emails.length === 0 || emails.length > 10 || emails.some((e) => !EMAIL_RE.test(e) || e.length > 120)) {
      return { error: "ownerEmails: lista de 1 a 10 correos válidos (donde el banco avisa)" };
    }
    out.ownerEmails = emails;
  }
  if (input.banks !== undefined || !partial) {
    const banks = input.banks === undefined ? BANK_IDS : Array.isArray(input.banks) ? [...new Set(input.banks)] : null;
    if (!banks || banks.length === 0 || banks.some((b) => !BANK_IDS.includes(b))) return { error: `banks: lista con ${BANK_IDS.join(", ")}` };
    out.banks = banks;
  }
  for (const [field, max, label] of [["payKey", 80, "la llave Bre-B donde pagan los clientes"], ["payHolder", 80, "el titular que ven los clientes"]]) {
    if (input[field] === undefined) continue;
    if (input[field] !== null && (typeof input[field] !== "string" || input[field].trim().length > max)) return { error: `${field}: ${label}, texto de hasta ${max} caracteres o null` };
    out[field] = input[field]?.trim() || null;
  }
  if (input.silentAfterHours !== undefined) {
    if (!Number.isInteger(input.silentAfterHours) || input.silentAfterHours < 0 || input.silentAfterHours > 8760) return { error: "silentAfterHours: horas sin avisos antes de alertar, de 0 (nunca) a 8760" };
    out.silentAfterHours = input.silentAfterHours;
  }
  if (input.tenantRef !== undefined) {
    if (input.tenantRef !== null && (typeof input.tenantRef !== "string" || input.tenantRef.length > 120)) return { error: "tenantRef: texto de hasta 120 caracteres o null" };
    out.tenantRef = input.tenantRef ? input.tenantRef.trim() : null;
  }
  return { value: out };
}

/**
 * The API for apps, authenticated with one of the app's keys (Authorization: Bearer prk_…):
 *   GET    /v1/payments?since=&limit=&account=&tenantRef=   the app's payments in arrival order
 *   POST   /v1/webhooks/test                                a payment.test event to the app's webhook
 *   GET    /v1/domains                                      the receiving domains this app may create accounts in
 *   POST   /v1/accounts                                     create a receiving account (for one of your customers; optional domain)
 *   GET    /v1/accounts?tenantRef=                          the app's receiving accounts
 *   GET    /v1/accounts/:id                                 one account (status, Gmail confirmation code…)
 *   PATCH  /v1/accounts/:id                                 change name / ownerEmails / banks / tenantRef / silentAfterHours / active
 *   DELETE /v1/accounts/:id                                 delete it (or disable it, when it already has payments)
 *   GET    /v1/accounts/:id/qr                              the account's Bre-B QR (image, text, amountFormat)
 *   PUT    /v1/accounts/:id/qr   { image?, payload?, amountFormat? }   set it, as the panel does
 *   DELETE /v1/accounts/:id/qr                              remove it
 *   POST   /v1/charges                                      ask a customer for an amount (unique amount + checkout page)
 *   GET    /v1/charges?status=&reference=&account=&tenantRef=
 *   GET    /v1/charges/:id
 *   POST   /v1/charges/:id/cancel                           frees its amount; only while pending
 *   POST   /v1/charges/:id/pay   { paymentId }              link a payment by hand
 * Returns false when the path isn't an API route.
 */
export async function handleApi(req, res, url, ctx) {
  const { store, log } = ctx;
  const publicUrl = ctx.config?.publicUrl ?? null;
  const path = url.pathname.replace(/\/+$/, "");
  if (!path.startsWith("/v1/")) return false;
  const done = (status, body) => (sendJson(res, status, body), true);

  const bearer = String(req.headers.authorization ?? "").match(/^Bearer\s+(.+)$/i)?.[1]?.trim();
  const app = store.keys.appFor(bearer);
  if (!app) return done(401, { error: "API key inválida" });
  const audit = (action, target, detail) => store.audit.add(`API · ${app.name}`, action, target, detail);

  if (path === "/v1/payments" && req.method === "GET") {
    const since = url.searchParams.get("since") ?? undefined;
    if (since && Number.isNaN(Date.parse(since))) return done(400, { error: "since debe ser una fecha ISO" });
    let payments = store.payments.listForApp(app.id, {
      since: since ? new Date(since).toISOString() : undefined,
      limit: Number(url.searchParams.get("limit") ?? 100) || 100,
    });
    const next = payments.at(-1)?.receivedAt ?? since ?? null;
    const account = url.searchParams.get("account");
    const tenantRef = url.searchParams.get("tenantRef");
    if (account) payments = payments.filter((p) => p.accountId === account);
    if (tenantRef) {
      const ids = new Set(store.accounts.byTenant(app.id, tenantRef).map((a) => a.id));
      payments = payments.filter((p) => ids.has(p.accountId));
    }
    payments = payments.map((p) => ({ ...p, chargeId: store.charges.byPayment(p.id)?.id ?? null }));
    return done(200, { payments, next });
  }

  if (path === "/v1/webhooks/test" && req.method === "POST") {
    const result = await sendTestEvent(store, app, log);
    return result ? done(200, result) : done(400, { error: "Esta app no tiene webhook" });
  }

  if (path === "/v1/domains" && req.method === "GET") {
    const allowed = store.domains.forApp(app.id);
    const def = appDefaultDomain(store, app.id, allowed);
    return done(200, { domains: allowed.map((d) => ({ name: d.name, default: d.name === def })) });
  }

  if (path === "/v1/accounts" && req.method === "POST") {
    if (store.domains.forApp(app.id).length === 0) return done(503, { error: "pagoradar no tiene dominio de recepción para esta app" });
    if (!createLimit(app.id)) return done(429, { error: "Demasiadas cuentas creadas en la última hora" });
    if (store.accounts.list(app.id).length >= MAX_ACCOUNTS_PER_APP) return done(409, { error: "Límite de cuentas de esta app" });
    const body = await readJson(req);
    if (body.error) return done(400, { error: body.error });
    const fields = accountFields(body.value);
    if (fields.error) return done(400, { error: fields.error });
    if (body.value.domain !== undefined && typeof body.value.domain !== "string") return done(400, { error: "domain: texto" });
    const { domain, error } = chooseDomain(store, app.id, body.value.domain);
    if (error) return done(400, { error });
    const created = store.accounts.create({ appId: app.id, domain, tenantRef: null, ...fields.value });
    const { payKey, payHolder, silentAfterHours } = fields.value;
    const a = payKey || payHolder || silentAfterHours !== undefined ? store.accounts.update(created.id, { payKey, payHolder, silentAfterHours }) : created;
    audit("Creó la cuenta receptora", a.id, `${a.name} · ${a.address}${a.tenantRef ? ` · cliente ${a.tenantRef}` : ""}`);
    return done(201, accountDTO(a));
  }

  if (path === "/v1/accounts" && req.method === "GET") {
    const tenantRef = url.searchParams.get("tenantRef");
    const list = tenantRef ? store.accounts.byTenant(app.id, tenantRef) : store.accounts.list(app.id);
    return done(200, { accounts: list.map(accountDTO) });
  }

  const q = path.match(/^\/v1\/accounts\/([\w-]+)\/qr$/);
  if (q) {
    const a = store.accounts.get(q[1]);
    if (!a || a.appId !== app.id) return done(404, { error: "Cuenta no encontrada" });
    if (req.method === "GET") return done(200, qrDTO(store.accountQr.get(a.id)));
    if (req.method === "DELETE") {
      store.accountQr.remove(a.id);
      audit("Quitó el QR de la cuenta", a.id, a.name);
      return done(200, qrDTO(null));
    }
    if (req.method === "PUT") {
      // Base64 grows the image by a third; leave room for the text too.
      const body = await readJson(req, Math.ceil(MAX_QR_BYTES * 4 / 3) + 8 * 1024);
      if (body.error) return done(body.error === "Cuerpo demasiado grande" ? 413 : 400, { error: body.error === "Cuerpo demasiado grande" ? "La imagen pesa demasiado: máximo 300 KB." : body.error });
      const v = qrFields(body.value, store.accountQr.get(a.id));
      if (v.error) return done(v.status ?? 400, { error: v.error });
      store.accountQr.set(a.id, v.value);
      audit("Cambió el QR de la cuenta", a.id, `${a.name}${v.value.image !== undefined ? " · imagen" : ""}${v.value.payload ? " · texto" : ""}`);
      return done(200, qrDTO(store.accountQr.get(a.id)));
    }
    return done(405, { error: "Método no permitido" });
  }

  const m = path.match(/^\/v1\/accounts\/([\w-]+)$/);
  if (m) {
    const a = store.accounts.get(m[1]);
    // Another app's account is answered exactly like a missing one.
    if (!a || a.appId !== app.id) return done(404, { error: "Cuenta no encontrada" });
    if (req.method === "GET") return done(200, accountDTO(a));
    if (req.method === "PATCH") {
      const body = await readJson(req);
      if (body.error) return done(400, { error: body.error });
      const fields = accountFields(body.value, { partial: true });
      if (fields.error) return done(400, { error: fields.error });
      if (body.value.active !== undefined && typeof body.value.active !== "boolean") return done(400, { error: "active: true o false" });
      store.accounts.update(a.id, fields.value);
      if (typeof body.value.active === "boolean") store.accounts.setDisabled(a.id, !body.value.active);
      audit("Editó la cuenta receptora", a.id, JSON.stringify({ ...fields.value, ...(typeof body.value.active === "boolean" ? { active: body.value.active } : {}) }));
      return done(200, accountDTO(store.accounts.get(a.id)));
    }
    if (req.method === "DELETE") {
      const hasPayments = store.payments.search({ accountId: a.id, limit: 1 }).total > 0;
      if (hasPayments) {
        store.accounts.setDisabled(a.id, true);
        audit("Desactivó la cuenta receptora (tiene pagos)", a.id, a.address);
        return done(200, { id: a.id, deleted: false, disabled: true });
      }
      store.accounts.remove(a.id);
      audit("Eliminó la cuenta receptora", a.id, a.address);
      return done(200, { id: a.id, deleted: true });
    }
  }

  if (path === "/v1/charges" || path.startsWith("/v1/charges/")) {
    if (expireCharges(store, { publicUrl })) void deliverDue(store, { log }).catch(() => {});
    // The QR's text rides only in API responses (not in events), and only while the charge can still be paid.
    const withQr = (c, dto) => ({ ...dto, qr: c.status === "pending" ? qrForCharge(store.accountQr.get(c.accountId), c.amount) : null });
    const dto = (c) => withQr(c, chargeDTO(c, store.accounts.get(c.accountId), publicUrl));

    if (path === "/v1/charges" && req.method === "POST") {
      if (!chargeLimit(app.id)) return done(429, { error: "Demasiados cobros creados en la última hora" });
      const body = await readJson(req);
      if (body.error) return done(400, { error: body.error });
      const r = createCharge(store, app, body.value);
      if (r.error) return done(r.status, { error: r.error });
      if (r.created) audit("Creó un cobro", r.charge.id, `$${r.charge.amount.toLocaleString("es-CO")} · ${r.account.name}${r.charge.reference ? ` · ref. ${r.charge.reference}` : ""}`);
      return done(r.created ? 201 : 200, withQr(r.charge, chargeDTO(r.charge, r.account, publicUrl)));
    }
    if (path === "/v1/charges" && req.method === "GET") {
      const q = url.searchParams;
      const status = q.get("status") || undefined;
      if (status && !CHARGE_STATUSES.includes(status)) return done(400, { error: `status: ${CHARGE_STATUSES.join(", ")}` });
      const { total, rows } = store.charges.search({
        appId: app.id,
        status,
        reference: q.get("reference") || undefined,
        accountId: q.get("account") || undefined,
        tenantRef: q.get("tenantRef") || undefined,
        limit: Number(q.get("limit") ?? 50) || 50,
        offset: Number(q.get("offset") ?? 0) || 0,
      });
      return done(200, { charges: rows.map(dto), total });
    }
    const cm = path.match(/^\/v1\/charges\/(chg_[a-z0-9]+)(?:\/(cancel|pay))?$/);
    const charge = cm ? store.charges.get(cm[1]) : null;
    if (!charge || charge.appId !== app.id) return done(404, { error: "Cobro no encontrado" });
    if (!cm[2] && req.method === "GET") return done(200, dto(charge));
    if (cm[2] === "cancel" && req.method === "POST") {
      if (!store.charges.cancel(charge.id)) return done(409, { error: `No se puede cancelar un cobro ${charge.status}` });
      audit("Canceló un cobro", charge.id, charge.reference);
      return done(200, dto(store.charges.get(charge.id)));
    }
    if (cm[2] === "pay" && req.method === "POST") {
      const body = await readJson(req);
      if (body.error) return done(400, { error: body.error });
      const payment = typeof body.value.paymentId === "string" ? store.payments.get(body.value.paymentId) : null;
      if (!payment || payment.appId !== app.id) return done(404, { error: "Pago no encontrado" });
      if (payment.accountId !== charge.accountId) return done(409, { error: "El pago llegó a otra cuenta receptora" });
      if (store.charges.byPayment(payment.id)) return done(409, { error: "Ese pago ya está asociado a otro cobro" });
      const paid = payManually(store, app, charge, payment, { publicUrl });
      if (!paid) return done(409, { error: "Ese cobro ya está pagado" });
      audit("Asoció un pago a un cobro", charge.id, payment.id);
      void deliverDue(store, { log }).catch(() => {});
      return done(200, dto(paid));
    }
  }

  return done(404, { error: "No encontrado" });
}

/** A payment.test event (fake data) to the app's webhook, delivered right away. Null when there's no webhook. */
export async function sendTestEvent(store, app, log = () => {}) {
  const at = new Date().toISOString();
  const event = makeEvent("payment.test", app.id, {
    id: `pay_test${Date.now().toString(36)}`, source: app.id, appId: app.id, accountId: null, bank: "nequi_negocios", method: "breb_qr",
    methodText: "QR Negocios Bre-B", amount: 1000, amountCents: 100000, currency: "COP", payerName: "Prueba Pagoradar",
    payerNameNormalized: "PRUEBA PAGORADAR", payerBank: "Nequi", reference: null, transactionId: null, accountHint: null,
    paidAt: at, receivedAt: at, account: null, charge: null,
  });
  if (!queueEvent(store, app, event)) return null;
  await deliverDue(store, { log });
  return { queued: 1, deliveries: store.deliveries.list({ appId: app.id, limit: 1 }) };
}
