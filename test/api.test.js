import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { openStore } from "../src/store.js";
import { createApp } from "../src/app.js";
import { masterKeyFrom } from "../src/security.js";
import { alertSilentAccounts, deliverDue } from "../src/webhooks.js";
import { deliver } from "../worker/src/index.js";
import { OWNER, gmailConfirmationEmail, nequiNegociosEmail, resolverFor } from "./fixtures.js";

const INGEST_SECRET = "i".repeat(40);
const masterKey = masterKeyFrom("ef".repeat(32));
let server, base, store, hookServer, received = [], keyA, keyB, appA;
const listen = (srv) => new Promise((r) => srv.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${srv.address().port}`)));

before(async () => {
  hookServer = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      received.push(JSON.parse(body));
      res.writeHead(200).end();
    });
  });
  const hookBase = await listen(hookServer);
  store = openStore(":memory:", { masterKey });
  store.settings.set("inbound_domain", "pagos.example.com");
  appA = store.apps.create({ name: "SaaS A", webhookUrl: `${hookBase}/a` });
  const appB = store.apps.create({ name: "SaaS B" });
  keyA = store.keys.create(appA.id, "test").key;
  keyB = store.keys.create(appB.id, "test").key;
  server = createServer(createApp({ store, config: { ingestSecret: INGEST_SECRET, masterKey, publicUrl: null }, resolver: resolverFor(), log: () => {} }));
  base = await listen(server);
});
after(() => {
  server.close();
  hookServer.close();
  store.close();
});

const api = (key, path, { method = "GET", body } = {}) =>
  fetch(base + path, { method, headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
const waitFor = async (pred, ms = 3000) => {
  const t = Date.now();
  while (Date.now() - t < ms) {
    if (pred()) return true;
    await new Promise((r) => setTimeout(r, 20));
  }
  return false;
};

let account;

test("create an account for one of your customers", async () => {
  let r = await api(keyA, "/v1/accounts", { method: "POST", body: { name: "", ownerEmails: [OWNER] } });
  assert.equal(r.status, 400);
  r = await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Tienda de Ana", ownerEmails: ["no-es-correo"] } });
  assert.equal(r.status, 400);
  r = await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Tienda de Ana", ownerEmails: [OWNER], banks: ["daviplata"] } });
  assert.equal(r.status, 400);
  r = await fetch(base + "/v1/accounts", { method: "POST", headers: { Authorization: `Bearer ${keyA}` }, body: "{nope" });
  assert.equal(r.status, 400);
  r = await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Tienda de Ana", ownerEmails: [OWNER.toUpperCase()], banks: ["nequi_negocios"], tenantRef: "org_42" } });
  assert.equal(r.status, 201);
  account = await r.json();
  assert.match(account.address, /^tienda-de-ana-[a-z2-9]{6}@pagos\.example\.com$/);
  assert.deepEqual(account.ownerEmails, [OWNER]);
  assert.equal(account.status, "pending");
  assert.equal(account.tenantRef, "org_42");
  assert.equal(account.setup.forwardTo, account.address);
  assert.equal(account.setup.gmailFilterFrom, "notificaciones@nequi.com.co");
});

test("list and read, scoped to the app; another app's account is a 404", async () => {
  assert.equal((await (await api(keyA, "/v1/accounts")).json()).accounts.length, 1);
  assert.equal((await (await api(keyA, "/v1/accounts?tenantRef=org_42")).json()).accounts[0].id, account.id);
  assert.equal((await (await api(keyA, "/v1/accounts?tenantRef=otro")).json()).accounts.length, 0);
  assert.equal((await api(keyB, `/v1/accounts/${account.id}`)).status, 404);
  assert.equal((await api(keyB, `/v1/accounts/${account.id}`, { method: "PATCH", body: { name: "x" } })).status, 404);
  assert.equal((await api(keyB, `/v1/accounts/${account.id}`, { method: "DELETE" })).status, 404);
  assert.equal((await (await api(keyB, "/v1/accounts")).json()).accounts.length, 0);
  assert.equal((await fetch(`${base}/v1/accounts`)).status, 401);
});

test("Gmail code and first notice: visible through the API and sent as events", async () => {
  const send = (raw) => deliver(new Uint8Array(raw), { to: account.address, from: "x@gmail.com" }, { PAGORADAR_URL: base, INGEST_SECRET }, { sleep: async () => {} });
  await send(await gmailConfirmationEmail({ subject: "(#246813579) Confirmación de reenvío de Gmail", to: account.address }));
  const read = await (await api(keyA, `/v1/accounts/${account.id}`)).json();
  assert.equal(read.confirmationCode, "246813579");
  assert.ok(await waitFor(() => received.some((e) => e.type === "account.confirmation_code")));
  const ev = received.find((e) => e.type === "account.confirmation_code");
  assert.equal(ev.data.code, "246813579");
  assert.equal(ev.data.account.tenantRef, "org_42");

  await send(await nequiNegociosEmail({ tx: "api-1" }));
  assert.ok(await waitFor(() => received.some((e) => e.type === "payment.received")));
  assert.ok(received.some((e) => e.type === "account.activated" && e.data.account.id === account.id));
  const pay = received.find((e) => e.type === "payment.received");
  assert.equal(pay.data.account.tenantRef, "org_42");
  assert.equal((await (await api(keyA, `/v1/accounts/${account.id}`)).json()).status, "active");
  const byTenant = await (await api(keyA, "/v1/payments?tenantRef=org_42")).json();
  assert.equal(byTenant.payments.length, 1);
  assert.equal((await (await api(keyA, "/v1/payments?tenantRef=otro")).json()).payments.length, 0);
});

test("update, disable, delete (disables when it has payments)", async () => {
  let r = await api(keyA, `/v1/accounts/${account.id}`, { method: "PATCH", body: { ownerEmails: ["nueva@gmail.com"], banks: ["nequi", "bancolombia"] } });
  const upd = await r.json();
  assert.deepEqual(upd.ownerEmails, ["nueva@gmail.com"]);
  assert.match(upd.setup.gmailFilterFrom, /notificaciones@nequi\.com\.co OR alertasynotificaciones/);
  assert.equal(upd.name, "Tienda de Ana", "untouched fields stay");
  r = await api(keyA, `/v1/accounts/${account.id}`, { method: "PATCH", body: { active: "no" } });
  assert.equal(r.status, 400);
  r = await api(keyA, `/v1/accounts/${account.id}`, { method: "PATCH", body: { active: false } });
  assert.equal((await r.json()).status, "disabled");
  r = await api(keyA, `/v1/accounts/${account.id}`, { method: "DELETE" });
  assert.deepEqual(await r.json(), { id: account.id, deleted: false, disabled: true });
  const fresh = await (await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Sin pagos", ownerEmails: [OWNER] } })).json();
  r = await api(keyA, `/v1/accounts/${fresh.id}`, { method: "DELETE" });
  assert.deepEqual(await r.json(), { id: fresh.id, deleted: true });
  assert.equal((await api(keyA, `/v1/accounts/${fresh.id}`)).status, 404);
  const actions = store.audit.list().map((a) => a.action);
  assert.ok(actions.includes("Creó la cuenta receptora") && actions.includes("Eliminó la cuenta receptora"));
});

test("account.silent: once per silence, only for accounts that were working, and a new notice clears it", async () => {
  const res = await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Callada", ownerEmails: [OWNER], silentAfterHours: 24 } });
  assert.equal(res.status, 201);
  const created = await res.json();
  assert.equal(created.silentAfterHours, 24);
  assert.equal(created.silent, false);
  assert.equal((await api(keyA, `/v1/accounts/${created.id}`, { method: "PATCH", body: { silentAfterHours: -1 } })).status, 400);
  const a = store.accounts.get(created.id);
  const longAgo = new Date(Date.now() - 25 * 3600_000).toISOString();
  const age = () => store.db.prepare("UPDATE accounts SET last_email_at = ? WHERE id = ?").run(longAgo, a.id);
  const silentEvents = () => received.filter((e) => e.type === "account.silent" && e.data.account.id === a.id);

  assert.equal(store.accounts.get(a.id).silent, false, "still waiting for its first notice: that's another state");
  assert.equal(alertSilentAccounts(store), 0);
  store.accounts.markActive(a.id);
  assert.equal(store.accounts.get(a.id).silent, false, "just heard from it");
  age();
  assert.equal(store.accounts.get(a.id).silent, true);
  assert.equal((await (await api(keyA, `/v1/accounts/${a.id}`)).json()).silent, true);

  assert.equal(alertSilentAccounts(store), 1);
  assert.equal(alertSilentAccounts(store), 0, "only once");
  await deliverDue(store);
  assert.ok(await waitFor(() => silentEvents().length === 1));
  assert.equal(silentEvents()[0].data.lastEmailAt, longAgo);
  assert.equal(silentEvents()[0].data.silentAfterHours, 24);

  // A valid notice: working again, and the next silence is told too.
  store.accounts.markActive(a.id);
  assert.equal(store.accounts.get(a.id).silent, false);
  age();
  assert.equal(alertSilentAccounts(store), 1);

  // "Never", or switched off: no alert.
  store.accounts.update(a.id, { silentAfterHours: 0 });
  assert.equal(store.accounts.get(a.id).silent, false);
  store.accounts.update(a.id, { silentAfterHours: 24 });
  store.accounts.setDisabled(a.id, true);
  assert.equal(store.accounts.get(a.id).silent, false);
  store.accounts.remove(a.id);
});

test("account QR by API: upload, read, text with the amount, replace, remove; another app can't", async () => {
  const { crc16 } = await import("../src/emvqr.js");
  const tlv = (id, v) => `${id}${String(v.length).padStart(2, "0")}${v}`;
  const body = tlv("00", "01") + tlv("01", "11") + tlv("26", tlv("01", "@tienda")) + tlv("53", "170") + tlv("58", "CO") + tlv("59", "TIENDA PRUEBA");
  const payload = `${body}6304${crc16(`${body}6304`)}`;
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(32)]).toString("base64");
  const acc = await (await api(keyA, "/v1/accounts", { method: "POST", body: { name: "Con QR", ownerEmails: [OWNER], payKey: "@tienda" } })).json();
  const qrPath = `/v1/accounts/${acc.id}/qr`;

  assert.deepEqual(await (await api(keyA, qrPath)).json(), { image: null, payload: null, amountFormat: null, readable: false });
  assert.equal((await api(keyB, qrPath)).status, 404, "another app's account");
  assert.equal((await api(keyB, qrPath, { method: "PUT", body: { image: png } })).status, 404);
  assert.equal((await api(keyA, qrPath, { method: "PUT", body: {} })).status, 400);
  assert.equal((await api(keyA, qrPath, { method: "PUT", body: { image: Buffer.from("<svg/>").toString("base64") } })).status, 400, "only PNG or JPEG");
  assert.equal((await api(keyA, qrPath, { method: "PUT", body: { payload: "hola" } })).status, 400, "not an EMVCo QR");
  assert.equal((await api(keyA, qrPath, { method: "PUT", body: { amountFormat: "keep" } })).status, 400, "the amount needs the text");
  assert.equal((await api(keyA, qrPath, { method: "PUT", body: { image: Buffer.alloc(301 * 1024, 1).toString("base64") } })).status, 413);

  let r = await api(keyA, qrPath, { method: "PUT", body: { image: `data:image/png;base64,${png}`, payload } });
  assert.equal(r.status, 200);
  let qr = await r.json();
  assert.equal(qr.image, `data:image/png;base64,${png}`);
  assert.equal(qr.payload, payload);
  assert.equal(qr.amountFormat, "keep", "a first readable QR carries the amount");
  assert.equal(qr.readable, true);

  // Charges of that account bring the QR with the amount; the checkout page shows the image.
  const charge = await (await api(keyA, "/v1/charges", { method: "POST", body: { account: acc.id, amount: 15000 } })).json();
  assert.equal(charge.qr.includesAmount, true);

  r = await api(keyA, qrPath, { method: "PUT", body: { amountFormat: null } });
  assert.equal((await r.json()).amountFormat, null);

  // A new image without its text drops the old text: customers never see a QR that was replaced.
  qr = await (await api(keyA, qrPath, { method: "PUT", body: { image: png } })).json();
  assert.equal(qr.payload, null);
  assert.equal(qr.readable, false);

  qr = await (await api(keyA, qrPath, { method: "DELETE" })).json();
  assert.equal(qr.image, null);
  assert.ok(!store.accountQr.get(acc.id));
});
