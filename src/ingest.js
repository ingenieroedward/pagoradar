import { createHash, createHmac } from "node:crypto";
import { analyzeEmail } from "./analyze.js";
import { domainIn } from "./parsers/index.js";
import { matchPayment } from "./charges.js";
import { safeEqual } from "./security.js";
import { deliverDue, makeEvent, paymentEvent, queueEvent } from "./webhooks.js";

export const MAX_EMAIL_BYTES = 5 * 1024 * 1024;
const TOLERANCE_SEC = 300;

/** The domains (Ajustes → "Capturar remitentes") whose rejected emails keep their text, to add a bank from them. */
export function captureDomains(store) {
  return String(store.settings.get("capture_senders", "")).split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
}

function captureSender(store, from) {
  const domain = String(from ?? "").split("@")[1] ?? "";
  return Boolean(domain) && domainIn(domain, captureDomains(store));
}

function dkimSummary(dkim = []) {
  if (!dkim.length) return "Firmas DKIM: ninguna";
  const line = (d) => `d=${d.domain ?? "?"} · ${d.result ?? "?"} · ${d.coversTo ? "cubre To" : "NO cubre To"} · ${d.wholeBody ? "cuerpo completo" : "cuerpo PARCIAL (l=)"}`;
  return `Firmas DKIM:\n${dkim.map(line).join("\n")}`;
}

/** What the Worker sends: HMAC-SHA256(INGEST_SECRET, "<timestamp>.<sha256 hex of the raw email>"). */
export function ingestSignature(secret, timestamp, raw) {
  const digest = createHash("sha256").update(raw).digest("hex");
  return createHmac("sha256", secret).update(`${timestamp}.${digest}`).digest("hex");
}

export function validIngestSignature(secret, headers, raw, now = Date.now()) {
  const ts = Number(headers["x-pagoradar-timestamp"]);
  const sig = String(headers["x-pagoradar-signature"] ?? "");
  return Number.isFinite(ts) && Math.abs(now / 1000 - ts) <= TOLERANCE_SEC && safeEqual(sig, ingestSignature(secret, ts, raw));
}

/**
 * Who may deliver this email: your Worker, signing with the server's INGEST_SECRET (any address), or the Worker in
 * someone else's Cloudflare account, signing with that account's secret — only for the domains in that account.
 * Returns { ok, domain } (domain: the recipient's, when pagoradar knows it).
 */
export function ingestAuth(store, secret, headers, raw, now = Date.now()) {
  const to = String(headers["x-pagoradar-to"] ?? "").trim().toLowerCase();
  const domain = to.includes("@") ? store.domains.get(to.slice(to.lastIndexOf("@") + 1)) : null;
  if (validIngestSignature(secret, headers, raw, now)) return { ok: true, domain };
  const own = domain?.cfAccountId && store.cfAccounts.secret(domain.cfAccountId);
  return { ok: Boolean(own && validIngestSignature(own, headers, raw, now)), domain };
}

/**
 * One email from the Worker, addressed to `to`. The receiving account is found by that address; its owner
 * emails and banks decide whether the notice counts (see analyze.js). Returns { result, reason?, paymentId? }.
 */
export async function ingestEmail(store, raw, to, { resolver, publicUrl = null, log = () => {} } = {}) {
  const address = String(to ?? "").trim().toLowerCase();
  const account = store.accounts.byAddress(address);
  const app = account ? store.apps.get(account.appId) : null;
  const active = account && account.status !== "disabled" && app?.active;
  const result = await analyzeEmail(raw, { ownerEmails: account?.ownerEmails ?? [], banks: account?.banks, resolver, address });

  if (result.reason === "gmail_forwarding_confirmation" || result.reason === "yahoo_forwarding_confirmation") {
    const provider = result.reason === "gmail_forwarding_confirmation" ? "Gmail" : "Yahoo";
    store.inbox.add({ appId: app?.id, accountId: account?.id, reason: result.reason, from: result.from, subject: result.subject, code: result.code, link: result.link, snippet: result.text });
    // Yahoo may write without a code or link we can find: its text stays in Correos, but there's nothing to put on the account.
    if (account && (provider === "Gmail" || result.code || result.link)) {
      store.accounts.recordConfirmation(account.id, result.code, result.link);
      queueEvent(store, app, makeEvent("account.confirmation_code", app.id, { account: { id: account.id, name: account.name, tenantRef: account.tenantRef, address }, code: result.code, link: result.link }));
      void deliverDue(store, { log }).catch(() => {});
    }
    log(`${provider} pide confirmar el reenvío hacia ${address}. Código: ${result.code ?? "(no se encontró)"} · Asunto: ${result.subject}`);
    if (result.link) log(`…o abre este enlace para confirmarlo: ${result.link}`);
    return { result: "rejected", reason: result.reason };
  }
  if (!account) {
    store.inbox.add({ reason: "unknown_address", from: result.from, subject: result.subject, snippet: `Para: ${address}` });
    log(`correo para una dirección que no es de ninguna cuenta: ${address}`);
    return { result: "rejected", reason: "unknown_address" };
  }
  if (!active) {
    store.inbox.add({ appId: app?.id, accountId: account.id, reason: "account_disabled", from: result.from, subject: result.subject });
    return { result: "rejected", reason: "account_disabled" };
  }
  if (!result.ok) {
    // Keep the text only for formats worth fixing (a genuine bank email we couldn't read), or from a sender an admin
    // asked to capture to add a new bank (Ajustes): with what its signatures covered, which the new parser depends on.
    const keepText = result.reason === "unrecognized" || result.reason === "not_approved";
    const captured = !keepText && captureSender(store, result.from);
    const snippet = keepText ? result.text : captured ? `${dkimSummary(result.dkim)}\n\n${result.text}` : null;
    store.inbox.add({ appId: app.id, accountId: account.id, reason: result.reason, from: result.from, subject: result.subject, snippet });
    log(`[${account.id}] correo rechazado (${result.reason}) de ${result.from || "?"}`);
    return { result: "rejected", reason: result.reason };
  }

  if (store.accounts.markActive(account.id)) {
    queueEvent(store, app, makeEvent("account.activated", app.id, { account: { id: account.id, name: account.name, tenantRef: account.tenantRef, address } }));
  }
  const payment = store.payments.add(app.id, account.id, result.payment);
  if (!payment) {
    log(`[${account.id}] aviso repetido de ${result.payment.bank}, ignorado`);
    return { result: "duplicate" };
  }
  store.accounts.touchPayment(account.id);
  const matched = matchPayment(store, app, account, payment, { publicUrl });
  queueEvent(store, app, paymentEvent(payment, account, matched?.charge));
  if (matched) queueEvent(store, app, matched.event);
  log(`[${app.id}/${account.id}] pago ${payment.id}: ${payment.bank} $${payment.amount.toLocaleString("es-CO")}${matched ? ` · paga el cobro ${matched.charge.id}` : ""}`);
  void deliverDue(store, { log }).catch(() => {});
  return { result: "accepted", paymentId: payment.id, chargeId: matched?.charge.id ?? null };
}
