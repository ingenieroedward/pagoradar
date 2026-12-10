import { test } from "node:test";
import assert from "node:assert/strict";
import { isPublicAddress, isPublicUrl } from "../src/netguard.js";
import { deliverDue, makeEvent, queueEvent } from "../src/webhooks.js";
import { openStore } from "../src/store.js";

test("private, loopback, link-local and other non-public addresses are refused", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "::", "fc00::1", "fd12::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
  for (const ip of ["93.184.216.34", "8.8.8.8", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.8.8"]) assert.equal(isPublicAddress(ip), true, ip);
  assert.equal(isPublicAddress("no-es-ip"), false);
});

test("a URL is public only if every address its host resolves to is", async () => {
  const lookup = async (host) => ({ "publico.example.com": [{ address: "93.184.216.34" }], "mixto.example.com": [{ address: "93.184.216.34" }, { address: "10.0.0.1" }] })[host] ?? [];
  assert.equal(await isPublicUrl("https://publico.example.com/hook", { lookup }), true);
  assert.equal(await isPublicUrl("https://mixto.example.com/hook", { lookup }), false);
  assert.equal(await isPublicUrl("https://nada.example.com/hook", { lookup }), false, "doesn't resolve");
  assert.equal(await isPublicUrl("http://127.0.0.1:3000/", { lookup }), false);
  assert.equal(await isPublicUrl("http://[::1]/", { lookup }), false);
  assert.equal(await isPublicUrl("http://8.8.8.8/", { lookup }), true);
  assert.equal(await isPublicUrl("no es url", { lookup }), false);
  assert.equal(await isPublicUrl("http://localhost:3000/", { lookup: async () => [{ address: "93.184.216.34" }] }), false, "localhost is never public");
});

test("deliveries: a client's webhook is re-checked on every send (the name may point somewhere else later)", async () => {
  const store = openStore(":memory:", { masterKey: Buffer.alloc(32, 1) });
  const app = store.apps.create({ name: "Del cliente", webhookUrl: "https://cambia.example.com/hook", webhookPublicOnly: true });
  queueEvent(store, app, makeEvent("payment.received", app.id, { ok: true }, "evt_ssrf_1"));
  let sent = 0;
  const fetchImpl = async () => (sent++, new Response("ok", { status: 200 }));
  await deliverDue(store, { fetchImpl, lookup: async () => [{ address: "10.0.0.7" }] });
  assert.equal(sent, 0, "never sent to the private network");
  const [d] = store.deliveries.list({ appId: app.id });
  assert.match(d.last_error, /red privada/);

  // An admin's app may point inside (their own services): no check.
  const mine = store.apps.create({ name: "Del admin", webhookUrl: "http://interno:8080/hook" });
  queueEvent(store, mine, makeEvent("payment.received", mine.id, { ok: true }, "evt_ssrf_2"));
  await deliverDue(store, { fetchImpl, lookup: async () => [{ address: "10.0.0.7" }] });
  assert.equal(sent, 1);
});
