import { parseAmountCents } from "../amount.js";
import { parseLongDate } from "../dates.js";

/**
 * Lulo bank (personal accounts): "¡Recibiste plata por Bre-B!" — the very subject Nequi uses, so the body decides.
 * The text arrives on one line; in the email each field has its own:
 *   "Recibiste $1.000 de ANA PRUEBA Origen cuenta • 0000 Destino ahorro • 1111 ID. transacción • 123456789
 *    Fecha 26 de octubre de 2026 Hora 4:56 p.m. © 2026. Lulo bank, Bogotá, Colombia."
 * Lulo uses the same layout for money that leaves the account ("Enviaste $… a …"): only "Recibiste" is a payment.
 */
const LULO = /lulo\s*bank|lulobank\.com/i;
// The name runs up to the next field; Lulo prints no "el …" after it like Nequi does.
const RECEIVED = /Recibiste\s*\$?\s*([\d.,]*\d)\s+de\s+(.+?)(?=\s+(?:Origen|Destino|ID\.?\s*transacci[oó]n|Fecha|Hora)\b|\s*[•©\d]|$)/i;
const TX_ID = /ID\.?\s*transacci[oó]n\s*[•:-]?\s*(\d+)/i;
const DESTINATION = /Destino\s+[a-záéíóú]+\s*[•:-]\s*(\d{4})\b/i;
const DATE = /Fecha\s+(\d{1,2}\s+de\s+[a-záéíóú]+\s+de\s+\d{4})/i;
const TIME = /Hora\s+(\d{1,2}:\d{2}\s*(?:[ap]\.?\s*m\.?)?)/i;

export const lulo = {
  id: "lulo",
  name: "Lulo bank",
  dkimDomains: ["lulobank.com"],
  matches: (text) => LULO.test(text) && RECEIVED.test(text),
  parse(text) {
    const m = RECEIVED.exec(text);
    if (!m) return null;
    const amountCents = parseAmountCents(m[1]);
    const payerName = m[2].replace(/[\s.,-]+$/, "").trim();
    if (amountCents == null || !payerName) return null;
    const date = DATE.exec(text)?.[1];
    const time = TIME.exec(text)?.[1];
    const account = DESTINATION.exec(text)?.[1];
    return {
      approved: true,
      amountCents,
      payerName,
      payerBank: null,
      reference: null,
      // Lulo's own id: the dedupe key, so the same notice forwarded twice is one payment.
      transactionId: TX_ID.exec(text)?.[1] ?? null,
      method: "breb",
      methodText: null,
      accountHint: account ? `*${account}` : null,
      // Without the hour it would be midnight and miss the charge it pays: then the email's own Date is used.
      paidAt: date && time ? parseLongDate(`${date} a las ${time}`) : null,
    };
  },
};
