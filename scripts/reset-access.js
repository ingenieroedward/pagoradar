// Usage (in the server's terminal, e.g. Dokploy → the service → Terminal): npm run reset-access -- tu@correo.com
// For whoever lost their password (or their 2-step app): prints a one-use link, valid 7 days, to choose a new password
// and set up the 2-step code again. There's no email to send it by: having the server is what proves who you are.
import { existsSync } from "node:fs";
import { openStore } from "../src/store.js";
import { masterKeyFrom } from "../src/security.js";

const email = String(process.argv[2] ?? "").trim().toLowerCase();
if (!email) {
  console.error("Uso: npm run reset-access -- tu@correo.com");
  process.exit(2);
}
const dbPath = process.env.DATABASE_PATH ?? "./data/pagoradar.db";
if (!existsSync(dbPath)) {
  console.error(`No existe la base de datos en ${dbPath}. ¿Estás en el contenedor de pagoradar?`);
  process.exit(1);
}
const store = openStore(dbPath, { masterKey: masterKeyFrom(process.env.MASTER_KEY) });
const person = store.admins.byEmail(email);
if (!person) {
  console.error(`No hay ninguna persona con el correo ${email}. Personas: ${store.admins.list().map((a) => a.email).join(", ")}`);
  store.close();
  process.exit(1);
}
const token = store.admins.newInvite(person.id);
store.audit.add("Terminal del servidor", "Generó un enlace para recuperar el acceso", person.email);
store.close();
const base = String(process.env.PUBLIC_URL ?? "").trim().replace(/\/+$/, "") || "http://localhost:3000";
console.log(`Enlace para ${email} (un solo uso, vence en 7 días):\n${base}/invite/${token}\n`);
console.log("Ahí eliges una contraseña nueva y luego configuras otra vez el código de 2 pasos.");
