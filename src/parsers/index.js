import { nequiNegocios } from "./nequiNegocios.js";
import { nequi } from "./nequi.js";
import { bancolombia } from "./bancolombia.js";
import { lulo } from "./lulo.js";
import { bbva } from "./bbva.js";

/**
 * Every bank email format pagoradar understands. Order matters: the first one that matches wins.
 * Lulo goes before Nequi: both send "¡Recibiste plata por Bre-B!", and only Lulo's body names its bank.
 */
export const PARSERS = [nequiNegocios, lulo, nequi, bancolombia, bbva];

export const BANK_IDS = PARSERS.map((p) => p.id);

/** Who sends each bank's notices: what the owner's Gmail filter forwards. */
export const BANK_SENDERS = {
  nequi_negocios: "notificaciones@nequi.com.co",
  nequi: "notificaciones@nequi.com.co",
  // Bancolombia sends from two subdomains (an. and ayn.): the filter needs both.
  bancolombia: "alertasynotificaciones@an.notificacionesbancolombia.com OR alertasynotificaciones@ayn.notificacionesbancolombia.com",
  lulo: "notificaciones@lulobank.com",
  bbva: "notificacionesbreb@bbva.com",
};

/** The Gmail filter "De:" text for a set of banks. */
export const gmailFilterFor = (banks) => [...new Set(banks.map((b) => BANK_SENDERS[b]).filter(Boolean))].join(" OR ");

/** Is `domain` the same as, or a subdomain of, one of `allowed`? */
export function domainIn(domain, allowed) {
  const d = String(domain || "").toLowerCase().replace(/\.$/, "");
  return allowed.some((a) => d === a || d.endsWith(`.${a}`));
}

/** The parsers whose bank could have signed a message from `signingDomains`. */
export function parsersFor(signingDomains, banks = BANK_IDS) {
  return PARSERS.filter((p) => banks.includes(p.id) && signingDomains.some((d) => domainIn(d, p.dkimDomains)));
}
