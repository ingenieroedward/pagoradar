import { parseAmountCents } from "../amount.js";
import { bogotaToIso } from "../dates.js";

/**
 * BBVA Colombia, Bre-B: "Recibiste dinero en tu cuenta a través de Bre-B." from notificacionesbreb@bbva.com.
 * The text arrives on one line; in the email each field has its own:
 *   "Tu dinero ya está disponible ANA , ya está disponible en tu Cuenta BBVA el dinero que PEDRO PRUEBA envió a tu
 *    llave de Alfanumérica. … Fecha y hora 2026/12/08 14:57 Valor recibido $ 9.000,00 Persona que envía PEDRO PRUEBA
 *    Tipo de llave Alfanumérica Cuenta destino *****1234 Código de operación 20261208…"
 * Signed by bbva.com (and amazonses.com, which is not BBVA's and so doesn't count).
 */
const BBVA = /Cuenta\s+BBVA|BBVA\s+Colombia/i;
// "Valor recibido" only appears on money that came in.
const AMOUNT = /Valor\s+recibido\s*\$?\s*([\d.,]*\d)/i;
// The name runs up to the next field.
const PAYER = /Persona\s+que\s+env[ií]a\s+(.+?)(?=\s+(?:Tipo\s+de\s+llave|Cuenta\s+destino|C[oó]digo\s+de\s+operaci[oó]n|Fecha|Valor)\b|$)/i;
const KEY_TYPE = /Tipo\s+de\s+llave\s+([A-Za-zÁÉÍÓÚáéíóúñÑ]+)/i;
const ACCOUNT = /Cuenta\s+destino\s*\**\s*(\d{4})\b/i;
const TX_ID = /C[oó]digo\s+de\s+operaci[oó]n\s*[:#]?\s*([A-Z0-9]+)/i;
// Year first: "2026/12/08 14:57".
const DATE = /Fecha\s+y\s+hora\s+(\d{4})[/-](\d{1,2})[/-](\d{1,2})\s+(\d{1,2}):(\d{2})(?::(\d{2}))?/i;

export const bbva = {
  id: "bbva",
  name: "BBVA",
  dkimDomains: ["bbva.com"],
  matches: (text) => BBVA.test(text) && AMOUNT.test(text) && PAYER.test(text),
  parse(text) {
    const amountCents = parseAmountCents(AMOUNT.exec(text)?.[1]);
    const payerName = PAYER.exec(text)?.[1].replace(/[\s.,-]+$/, "").trim();
    if (amountCents == null || !payerName) return null;
    const d = DATE.exec(text);
    const keyType = KEY_TYPE.exec(text)?.[1];
    const account = ACCOUNT.exec(text)?.[1];
    return {
      approved: true,
      amountCents,
      payerName,
      payerBank: null,
      reference: null,
      // BBVA's own operation code: the dedupe key, so the same notice forwarded twice is one payment.
      transactionId: TX_ID.exec(text)?.[1] ?? null,
      method: "breb",
      methodText: keyType ? `llave ${keyType.toLowerCase()}` : null,
      accountHint: account ? `*${account}` : null,
      paidAt: d ? bogotaToIso(Number(d[1]), Number(d[2]), Number(d[3]), Number(d[4]), Number(d[5]), Number(d[6] ?? 0)) : null,
    };
  },
};
