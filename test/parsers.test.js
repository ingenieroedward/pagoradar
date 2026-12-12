import { test } from "node:test";
import assert from "node:assert/strict";
import { htmlToText, normalizeName, titleCase } from "../src/text.js";
import { nequiNegocios } from "../src/parsers/nequiNegocios.js";
import { nequi } from "../src/parsers/nequi.js";
import { bancolombia } from "../src/parsers/bancolombia.js";
import { lulo } from "../src/parsers/lulo.js";
import { bbva } from "../src/parsers/bbva.js";
import { PARSERS } from "../src/parsers/index.js";
import { squash } from "../src/text.js";
import { bancolombiaText, bbvaText, luloText, nequiNegociosHtml, nequiPersonalHtml } from "./fixtures.js";

test("Nequi Negocios: every field of the sale", () => {
  const text = htmlToText(nequiNegociosHtml());
  assert.ok(nequiNegocios.matches(text));
  assert.deepEqual(nequiNegocios.parse(text), {
    approved: true,
    amountCents: 2500000,
    payerName: "ANA MARIA PRUEBA LOPEZ",
    payerBank: "Banco de Pruebas",
    reference: "M00000001",
    transactionId: "abc123def456",
    method: "breb_qr",
    methodText: "QR Negocios Bre-B",
    accountHint: null,
    paidAt: "2026-10-01T15:22:53.000Z",
  });
  assert.equal(nequiNegocios.parse(htmlToText(nequiNegociosHtml({ status: "Rechazada" }))).approved, false);
});

test("Nequi personal: amount, payer, bank and date from one sentence", () => {
  const text = htmlToText(nequiPersonalHtml());
  assert.ok(nequi.matches(text));
  const p = nequi.parse(text);
  assert.equal(p.amountCents, 10000000);
  assert.equal(p.payerName, "Carlos Andres Prueba Ruiz");
  assert.equal(p.payerBank, "Banco Uno");
  assert.equal(p.paidAt, "2026-09-17T00:09:00.000Z");
  assert.equal(p.method, "breb");
  assert.equal(nequi.matches("Enviaste 50.000 a Pedro el 1 de octubre de 2026"), false);
});

test("one o'clock is \"a la 1:44\", and a date without its time isn't midnight", () => {
  const at = (text) => nequi.parse(text).paidAt;
  assert.equal(at("Recibiste 3.000 de Ana Prueba el 16 de noviembre de 2026 a la 1:44 p.m, desde el banco Banco Uno."), "2026-11-16T18:44:00.000Z");
  assert.equal(at("Recibiste 3.000 de Ana Prueba el 16 de noviembre de 2026 a la 1:05 a. m."), "2026-11-16T06:05:00.000Z");
  assert.equal(at("Recibiste 3.000 de Ana Prueba el 16 de noviembre de 2026, desde el banco Banco Uno."), null, "the email's Date is used instead");
  assert.equal(bancolombia.parse("Bancolombia: Recibiste una transferencia por $3,000.00 de ANA PRUEBA en tu cuenta **1234, el 16/11/2026 a la 1:44 p.m.").paidAt, "2026-11-16T18:44:00.000Z");
});

test("Bancolombia: US-style amount, account and llave", () => {
  const p = bancolombia.parse(bancolombiaText().replace(/\s+/g, " "));
  assert.equal(p.amountCents, 400000);
  assert.equal(p.payerName, "LUISA FERNANDA PRUEBA");
  assert.equal(p.accountHint, "*0000");
  assert.equal(p.methodText, "llave tienda@ejemplo.com");
  assert.equal(p.paidAt, "2026-09-30T23:16:00.000Z");
  const alt = bancolombia.parse("Bancolombia: Recibiste una transferencia por $50,000.00 de PEDRO PRUEBA en tu cuenta **1234, el 01/10/2026 a las 09:05.");
  assert.equal(alt.amountCents, 5000000);
  assert.equal(alt.payerName, "PEDRO PRUEBA");
  assert.equal(alt.method, "transfer");
});

test("Lulo bank: fields on their own lines, \"•\" separators, date and hour apart", () => {
  const text = squash(luloText());
  assert.ok(lulo.matches(text));
  assert.deepEqual(lulo.parse(text), {
    approved: true,
    amountCents: 1250000,
    payerName: "SOFIA PRUEBA GOMEZ",
    payerBank: null,
    reference: null,
    transactionId: "900000001",
    method: "breb",
    methodText: null,
    accountHint: "*1111",
    paidAt: "2026-10-26T21:56:00.000Z",
  });
  assert.equal(lulo.parse(squash(luloText({ amount: "$1" }))).amountCents, 100);
  assert.equal(lulo.parse(squash(luloText({ amount: "$ 1.234,56" }))).amountCents, 123456);
  assert.equal(lulo.parse(squash(luloText({ payer: "MARIA FERNANDA PRUEBA\r\nGONZALEZ" }))).payerName, "MARIA FERNANDA PRUEBA GONZALEZ", "a long name wrapped by the mail client");
  // Money that LEFT the account has the same layout: never a payment.
  assert.equal(lulo.matches(squash(luloText({ verb: "Enviaste" }).replace(" de ", " a "))), false);
  // Without its hour the date would be midnight: the email's Date is used instead.
  assert.equal(lulo.parse(squash(luloText()).replace(/Hora [^©]+/, "")).paidAt, null);
});

test("Lulo and Nequi share the subject: the body decides, and Lulo is tried first", () => {
  const luloBody = squash(luloText());
  const nequiBody = htmlToText(nequiPersonalHtml());
  assert.equal(PARSERS.find((p) => p.matches(luloBody))?.id, "lulo");
  assert.equal(PARSERS.find((p) => p.matches(nequiBody))?.id, "nequi");
  assert.equal(lulo.matches(nequiBody), false, "no Lulo marker in a Nequi notice");
  assert.ok(PARSERS.indexOf(lulo) < PARSERS.findIndex((p) => p.id === "nequi"));
});

test("names", () => {
  assert.equal(normalizeName("  José  Díaz-Pérez Muñoz "), "JOSE DIAZ PEREZ MUNOZ");
  assert.equal(titleCase("ANA MARÍA DE LA PEÑA"), "Ana María De La Peña");
});

test("BBVA Bre-B: amount, payer, key type, account, operation code, date year first", () => {
  const text = squash(bbvaText());
  assert.ok(bbva.matches(text));
  assert.equal(PARSERS.find((p) => p.matches(text))?.id, "bbva");
  assert.deepEqual(bbva.parse(text), {
    approved: true,
    amountCents: 900000,
    payerName: "PEDRO PRUEBA GOMEZ",
    payerBank: null,
    reference: null,
    transactionId: "20261208000000001ENT000000000000000",
    method: "breb",
    methodText: "llave alfanumérica",
    accountHint: "*1234",
    paidAt: "2026-12-08T19:57:00.000Z",
  });
  assert.equal(bbva.parse(squash(bbvaText({ amount: "$ 1.250.000,50" }))).amountCents, 125000050);
  assert.equal(bbva.parse(squash(bbvaText({ payer: "MARIA FERNANDA\r\nPRUEBA" }))).payerName, "MARIA FERNANDA PRUEBA");
  assert.equal(bbva.matches(squash(bbvaText()).replace("Valor recibido", "Valor enviado")), false, "only money that came in");
  for (const p of PARSERS.filter((p) => p !== bbva)) assert.equal(p.matches(text), false, `${p.id} must not read a BBVA notice`);
});

test("Bancolombia: \"recibiste un pago\" to a key, with \"conectado\" (masculine) and US-style cents", () => {
  const text = "¡Listo! Todo salió bien con tus movimientos Bancolombia: TIENDAPRUEBA, recibiste un pago de ANA PRUEBA GOMEZ por $1.00 en tu cuenta *1234 conectado a la llave @tiendaprueba el 12/12/2026 a las 18:13. Con llaves es de una y gratis.";
  assert.ok(bancolombia.matches(text));
  assert.equal(PARSERS.find((p) => p.matches(text))?.id, "bancolombia");
  const p = bancolombia.parse(text);
  assert.equal(p.amountCents, 100);
  assert.equal(p.payerName, "ANA PRUEBA GOMEZ");
  assert.equal(p.accountHint, "*1234");
  assert.equal(p.method, "breb");
  assert.equal(p.methodText, "llave @tiendaprueba");
  assert.equal(p.paidAt, "2026-12-12T23:13:00.000Z");
});
