const FIREBASE_ISSUER = "https://securetoken.google.com/";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FIREBASE_CERTS_URL = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";
const encoder = new TextEncoder();

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" } });
}
function b64urlBytes(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
function b64urlText(value) { return b64urlBytes(encoder.encode(value)); }
function decodeB64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function decodeJwt(token) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Token inválido.");
  return { header: JSON.parse(new TextDecoder().decode(decodeB64url(parts[0]))), payload: JSON.parse(new TextDecoder().decode(decodeB64url(parts[1]))), signature: decodeB64url(parts[2]), signed: encoder.encode(parts[0] + "." + parts[1]) };
}
async function verifyFirebaseToken(token, projectId) {
  const parsed = decodeJwt(token);
  if (parsed.header.alg !== "RS256" || !parsed.header.kid) throw new Error("Firma no admitida.");
  const response = await fetch(FIREBASE_CERTS_URL, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!response.ok) throw new Error("No se pudieron verificar las credenciales.");
  const keys = await response.json();
  const jwk = keys.keys.find(key => key.kid === parsed.header.kid);
  if (!jwk) throw new Error("Firma desconocida.");
  const publicKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, parsed.signature, parsed.signed);
  const p = parsed.payload;
  const now = Math.floor(Date.now() / 1000);
  if (!valid || p.aud !== projectId || p.iss !== FIREBASE_ISSUER + projectId || !p.sub || p.sub.length > 128 || !p.exp || p.exp <= now || !p.iat || p.iat > now + 60 || !p.auth_time) throw new Error("Sesión de Firebase no válida.");
  return p;
}
function toFsValue(value) {
  if (value === null) return { nullValue: null };
  if (typeof value === "string") return { stringValue: value };
  if (typeof value === "boolean") return { booleanValue: value };
  if (typeof value === "number") return Number.isInteger(value) ? { integerValue: String(value) } : { doubleValue: value };
  if (Array.isArray(value)) return { arrayValue: { values: value.map(toFsValue) } };
  if (value && typeof value === "object" && value.__timestamp) return { timestampValue: value.__timestamp };
  const fields = {};
  for (const [k, v] of Object.entries(value)) fields[k] = toFsValue(v);
  return { mapValue: { fields } };
}
function fromFsValue(v) {
  if (!v) return null;
  if ("stringValue" in v) return v.stringValue;
  if ("integerValue" in v) return Number(v.integerValue);
  if ("doubleValue" in v) return v.doubleValue;
  if ("booleanValue" in v) return v.booleanValue;
  if ("timestampValue" in v) return v.timestampValue;
  if ("nullValue" in v) return null;
  if ("mapValue" in v) return fromFsFields(v.mapValue.fields || {});
  if ("arrayValue" in v) return (v.arrayValue.values || []).map(fromFsValue);
  return null;
}
function fromFsFields(fields = {}) {
  const result = {};
  for (const [k, v] of Object.entries(fields)) result[k] = fromFsValue(v);
  return result;
}
function fsFields(data) {
  const fields = {};
  for (const [k, v] of Object.entries(data)) fields[k] = toFsValue(v);
  return fields;
}
function docName(env, collection, id) {
  return `projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents/${collection}/${encodeURIComponent(id)}`;
}
function docPath(env, collection, id) {
  return `https://firestore.googleapis.com/v1/${docName(env, collection, id)}`;
}
async function accessToken(env, scope = "https://www.googleapis.com/auth/datastore") {
  const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
  if (!account.client_email || !account.private_key) throw new Error("Falta configurar la cuenta de servicio.");
  const now = Math.floor(Date.now() / 1000);
  const header = b64urlText(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claim = b64urlText(JSON.stringify({ iss: account.client_email, scope, aud: GOOGLE_TOKEN_URL, iat: now, exp: now + 3600 }));
  const unsigned = header + "." + claim;
  const pem = account.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g, "");
  const der = Uint8Array.from(atob(pem), c => c.charCodeAt(0));
  const key = await crypto.subtle.importKey("pkcs8", der, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["sign"]);
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, encoder.encode(unsigned));
  const assertion = unsigned + "." + b64urlBytes(new Uint8Array(signature));
  const form = new URLSearchParams({ grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion });
  const response = await fetch(GOOGLE_TOKEN_URL, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: form });
  if (!response.ok) throw new Error("No se pudo autenticar el servicio de Firestore.");
  return (await response.json()).access_token;
}
async function fsRequest(env, path, options = {}) {
  const token = await accessToken(env);
  const response = await fetch(path, { ...options, headers: { authorization: "Bearer " + token, "content-type": "application/json", ...(options.headers || {}) } });
  const raw = await response.text();
  let body = {};
  if (raw) {
    try { body = JSON.parse(raw); }
    catch { body = raw.split("\n").filter(line => line.trim()).map(line => JSON.parse(line)); }
  }
  if (!response.ok) {
    const error = new Error(body.error?.message || "Error de Firestore.");
    error.status = response.status;
    throw error;
  }
  return body;
}
async function fsGet(env, collection, id, transaction) {
  const url = docPath(env, collection, id);
  if (transaction) {
    const result = await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:batchGet`, { method: "POST", body: JSON.stringify({ documents: [docName(env, collection, id)], transaction }) });
    return Array.isArray(result) ? result[0] : result;
  }
  return fsRequest(env, url);
}

async function authAdminRequest(env, method, body) {
  const token = await accessToken(env, "https://www.googleapis.com/auth/identitytoolkit");
  const response = await fetch(`https://identitytoolkit.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/${method}`, {
    method: "POST",
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    body: JSON.stringify(body)
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(result.error?.message || "No se pudieron actualizar los permisos de Firebase Authentication.");
    error.status = response.status;
    throw error;
  }
  return result;
}
async function getAuthCustomClaims(env, uid) {
  const result = await authAdminRequest(env, "accounts:lookup", { localId: [uid] });
  const raw = result.users?.[0]?.customAttributes || "{}";
  try { return JSON.parse(raw); } catch { throw new Error("Los permisos actuales de la cuenta no tienen un formato válido."); }
}
async function setAuthCustomClaims(env, uid, customClaims) {
  return authAdminRequest(env, "accounts:update", { localId: uid, customAttributes: JSON.stringify(customClaims || {}) });
}
function ownerOnly(actor) {
  if (actor.role !== "OWNER") throw httpError("Solo OWNER puede administrar invitaciones y co-propietarios.", 403);
}
async function sha256TextHex(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(String(value)));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
async function createCoOwnerInvitation(env, actor) {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  const token = b64urlBytes(bytes);
  const id = await sha256TextHex(token);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 24 * 60 * 60 * 1000);
  const data = {
    status: "ACTIVE", role: "CO-OWNER",
    createdByUid: actor.uid, createdByEmail: actor.email || "",
    createdAt: { __timestamp: now.toISOString() },
    expiresAt: { __timestamp: expiresAt.toISOString() }
  };
  const writes = [
    { update: { name: docName(env, "coOwnerInvitations", id), fields: fsFields(data) }, currentDocument: { exists: false } },
    auditWriteOperation(env, actor, "COOWNER_INVITATION_CREATED", { invitationId: id, expiresAt: expiresAt.toISOString() }, now.toISOString())
  ];
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  const link = new URL("/mediguia/invitacion.html", env.SITE_ORIGIN || "https://docmichi2026.github.io");
  link.searchParams.set("token", token);
  return json({ ok: true, id, link: link.toString(), expiresAt: expiresAt.toISOString() }, 201);
}
async function listCoOwners(env) {
  const base = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`;
  const queryCollection = async collectionId => {
    const rows = await fsRequest(env, base, { method: "POST", body: JSON.stringify({ structuredQuery: { from: [{ collectionId }], limit: 500 } }) });
    return (rows || []).filter(row => row.document).map(row => ({ id: row.document.name.split("/").pop(), data: fromFsFields(row.document.fields || {}) }));
  };
  const [users, invitations] = await Promise.all([queryCollection("users"), queryCollection("coOwnerInvitations")]);
  return json({
    ok: true,
    coOwners: users.filter(x => x.data.adminRole === "CO-OWNER").map(x => ({
      uid: x.id, email: x.data.email || "", name: x.data.displayName || x.data.name || "",
      grantedAt: x.data.adminRoleGrantedAt || null
    })),
    invitations: invitations.map(x => ({
      id: x.id, status: x.data.status, createdAt: x.data.createdAt || null,
      expiresAt: x.data.expiresAt || null, createdByEmail: x.data.createdByEmail || "",
      redeemedByEmail: x.data.redeemedByEmail || ""
    })).sort((a,b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")))
  });
}
async function revokeCoOwnerInvitation(env, actor, id) {
  if (!/^[a-f0-9]{64}$/.test(String(id || ""))) throw httpError("La invitación no es válida.", 400);
  const doc = await fsGet(env, "coOwnerInvitations", id);
  const data = fromFsFields(doc.fields || {});
  if (data.status !== "ACTIVE") throw httpError("La invitación ya no está activa.", 409);
  const now = new Date().toISOString();
  const writes = [
    { update: { name: doc.name, fields: fsFields({ status: "REVOKED", revokedAt: { __timestamp: now }, revokedByUid: actor.uid }) }, updateMask: { fieldPaths: ["status","revokedAt","revokedByUid"] }, currentDocument: { updateTime: doc.updateTime } },
    auditWriteOperation(env, actor, "COOWNER_INVITATION_REVOKED", { invitationId: id }, now)
  ];
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  return json({ ok: true });
}
async function acceptCoOwnerInvitation(request, env, actor) {
  let stage = "validar los datos de la invitación";
  try {
    requireJson(request);
    const body = await readJson(request);
    const token = String(body.token || "");
    if (!/^[A-Za-z0-9_-]{40,60}$/.test(token)) throw httpError("El enlace de invitación no es válido.", 400);
    if (!actor.emailVerified) throw httpError("Primero debes verificar tu correo electrónico y volver a iniciar sesión.", 403);
    if (actor.role === "OWNER" || actor.role === "CO-OWNER") throw httpError("Esta cuenta ya tiene permisos administrativos.", 409);

    stage = "consultar la invitación en Firestore";
    const id = await sha256TextHex(token);
    const invitation = await fsGet(env, "coOwnerInvitations", id);
    const invitationData = fromFsFields(invitation.fields || {});
    if (invitationData.status !== "ACTIVE") throw httpError("Esta invitación ya fue utilizada o revocada.", 409);
    if (!invitationData.expiresAt || new Date(invitationData.expiresAt) <= new Date()) throw httpError("La invitación venció. Solicita un enlace nuevo.", 410);

    stage = "consultar la cuenta en Firestore";
    const userDoc = await fsGet(env, "users", actor.uid).catch(error => { if (error.status === 404) return null; throw error; });
    if (userDoc) {
      const existingUser = fromFsFields(userDoc.fields || {});
      if (String(existingUser.accountStatus || "ACTIVE").toUpperCase() !== "ACTIVE") throw httpError("La cuenta no está activa y no puede recibir permisos administrativos.", 403);
    }
    if (invitationData.role !== "CO-OWNER") throw httpError("El enlace no corresponde a una invitación CO-OWNER.", 400);

    stage = "consultar los permisos actuales de Firebase Authentication";
    const previousClaims = await getAuthCustomClaims(env, actor.uid);
    const nextClaims = { ...previousClaims, role: "CO-OWNER" };

    stage = "asignar el rol CO-OWNER en Firebase Authentication";
    await setAuthCustomClaims(env, actor.uid, nextClaims);

    const now = new Date().toISOString();
    const displayName = String(body.displayName || actor.displayName || (actor.email || "").split("@")[0] || "Co-owner").trim().replace(/\\s+/g, " ").slice(0, 120);
    const userFields = { adminRole: "CO-OWNER", adminRoleGrantedAt: { __timestamp: now }, email: actor.email || "", displayName };
    let writes;
    if (userDoc) {
      writes = [
        { update: { name: userDoc.name, fields: fsFields(userFields) }, updateMask: { fieldPaths: Object.keys(userFields) }, currentDocument: { updateTime: userDoc.updateTime } },
        { update: { name: invitation.name, fields: fsFields({ status: "REDEEMED", redeemedByUid: actor.uid, redeemedByEmail: actor.email || "", redeemedAt: { __timestamp: now } }) }, updateMask: { fieldPaths: ["status","redeemedByUid","redeemedByEmail","redeemedAt"] }, currentDocument: { updateTime: invitation.updateTime } },
        auditWriteOperation(env, actor, "COOWNER_INVITATION_ACCEPTED", { invitationId: id }, now)
      ];
    } else {
      writes = [
        { update: { name: docName(env, "users", actor.uid), fields: fsFields({ ...userFields, accountStatus: "ACTIVE", displayName: actor.email || "Co-owner" }) }, currentDocument: { exists: false } },
        { update: { name: invitation.name, fields: fsFields({ status: "REDEEMED", redeemedByUid: actor.uid, redeemedByEmail: actor.email || "", redeemedAt: { __timestamp: now } }) }, updateMask: { fieldPaths: ["status","redeemedByUid","redeemedByEmail","redeemedAt"] }, currentDocument: { updateTime: invitation.updateTime } },
        auditWriteOperation(env, actor, "COOWNER_INVITATION_ACCEPTED", { invitationId: id }, now)
      ];
    }

    stage = "guardar la aceptación y el registro administrativo en Firestore";
    try {
      await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
    } catch (error) {
      await setAuthCustomClaims(env, actor.uid, previousClaims).catch(rollbackError => {
        console.error("COOWNER_ROLE_ROLLBACK_FAILURE", rollbackError.status || 500, rollbackError.message || "");
      });
      throw error;
    }

    return json({ ok: true, role: "CO-OWNER", message: "Invitación aceptada. Cierra sesión e inicia sesión nuevamente para actualizar tus permisos." });
  } catch (error) {
    console.error("COOWNER_ACCEPT_FAILURE", stage, error.status || 500, error.message || "");
    if (error.status && error.status < 500) throw error;
    throw httpError(`No se pudo completar la aceptación: ${stage}.`, error.status || 500);
  }
}
async function revokeCoOwner(env, actor, uid) {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(String(uid || ""))) throw httpError("La cuenta indicada no es válida.", 400);
  const userDoc = await fsGet(env, "users", uid);
  const userData = fromFsFields(userDoc.fields || {});
  if (userData.adminRole !== "CO-OWNER") throw httpError("La cuenta no figura como CO-OWNER activo.", 409);
  const previousClaims = await getAuthCustomClaims(env, uid);
  const nextClaims = { ...previousClaims };
  delete nextClaims.role;
  await setAuthCustomClaims(env, uid, nextClaims);
  const now = new Date().toISOString();
  const writes = [
    { update: { name: userDoc.name, fields: fsFields({ adminRole: "REVOKED", adminRoleRevokedAt: { __timestamp: now }, adminRoleRevokedByUid: actor.uid }) }, updateMask: { fieldPaths: ["adminRole","adminRoleRevokedAt","adminRoleRevokedByUid"] }, currentDocument: { updateTime: userDoc.updateTime } },
    auditWriteOperation(env, actor, "COOWNER_REVOKED", { uid, email: userData.email || "" }, now)
  ];
  try {
    await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  } catch (error) {
    await setAuthCustomClaims(env, uid, previousClaims).catch(() => {});
    throw error;
  }
  return json({ ok: true });
}
function auditWriteOperation(env, actor, action, details = {}, createdAt = new Date().toISOString()) {
  const id = crypto.randomUUID();
  return {
    update: {
      name: docName(env, "auditLogs", id),
      fields: fsFields({ actorUid: actor.uid, actorEmail: actor.email || "", action, details, createdAt: { __timestamp: createdAt } })
    },
    currentDocument: { exists: false }
  };
}
function httpError(message, status = 400) {
  const error = new Error(message);
  error.status = status;
  return error;
}
function requireJson(request) {
  if (!request.headers.get("content-type")?.toLowerCase().includes("application/json")) {
    const error = new Error("Se requiere contenido JSON."); error.status = 415; throw error;
  }
}
async function readJson(request) {
  try { return await request.json(); }
  catch { const error = new Error("El cuerpo JSON no es válido."); error.status = 400; throw error; }
}
function makeCode() {
  const bytes = crypto.getRandomValues(new Uint8Array(9));
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let raw = "";
  for (const b of bytes) raw += alphabet[b % alphabet.length];
  return "MG-" + raw.slice(0, 4) + "-" + raw.slice(4, 8) + "-" + raw.slice(8);
}
async function hashCode(code) {
  const bytes = await crypto.subtle.digest("SHA-256", encoder.encode(code.trim().toUpperCase()));
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}
function cleanCode(code) { return String(code || "").trim().toUpperCase().replace(/\s+/g, ""); }
async function authenticate(request, env, adminOnly = false) {
  const header = request.headers.get("authorization") || "";
  if (!header.startsWith("Bearer ")) throw new Error("Inicia sesión para continuar.");
  const claims = await verifyFirebaseToken(header.slice(7), env.FIREBASE_PROJECT_ID);
  const actor = { uid: claims.sub, email: claims.email || "", displayName: claims.name || "", emailVerified: claims.email_verified === true, role: claims.role || "" };
  if (actor.role === "CO-OWNER") {
    let userData = {};
    try { userData = fromFsFields((await fsGet(env, "users", actor.uid)).fields || {}); }
    catch (error) { if (error.status !== 404) throw error; }
    if (userData.adminRole !== "CO-OWNER" || String(userData.accountStatus || "ACTIVE").toUpperCase() !== "ACTIVE") {
      throw httpError("Los permisos de CO-OWNER ya no están activos.", 403);
    }
  }
  if (adminOnly && !["OWNER", "CO-OWNER"].includes(actor.role)) {
    const e = new Error("No tienes permisos para esta acción."); e.status = 403; throw e;
  }
  return actor;
}
function validDeviceId(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{20,120}$/.test(value);
}
async function registerStudent(request, env, student) {
  requireJson(request);
  const body = await readJson(request);
  const displayName = String(body.displayName || "").trim().replace(/\s+/g, " ").slice(0, 120);
  const deviceId = String(body.deviceId || "");
  if (displayName.length < 2) return json({ error: "Escribe tu nombre para completar el registro." }, 400);
  if (!validDeviceId(deviceId)) return json({ error: "No se pudo identificar este dispositivo. Recarga la página e inténtalo nuevamente." }, 400);
  const now = new Date().toISOString();
  const name = docName(env, "users", student.uid);
  let existing = null;
  try { existing = await fsGet(env, "users", student.uid); }
  catch (error) { if (error.status !== 404) throw error; }
  const current = existing ? fromFsFields(existing.fields) : {};
  const adminAccount = ["OWNER", "CO-OWNER"].includes(student.role);
  let deviceStatus = "AUTHORIZED";
  let authorizedDeviceId = current.authorizedDeviceId || "";
  let deviceChangeRequest = current.deviceChangeRequest || null;

  if (!adminAccount) {
    if (!authorizedDeviceId) {
      authorizedDeviceId = deviceId;
      deviceChangeRequest = null;
    } else if (authorizedDeviceId !== deviceId) {
      deviceStatus = "PENDING";
      deviceChangeRequest = { deviceId, requestedAt: now, status: "PENDING" };
    } else {
      // Mantener cualquier solicitud pendiente hasta que administración la resuelva.
      deviceChangeRequest = current.deviceChangeRequest || null;
    }
  }

  const data = existing
    ? { ...current, displayName, email: student.email || current.email || "", updatedAt: { __timestamp: now }, authorizedDeviceId: adminAccount ? (current.authorizedDeviceId || null) : authorizedDeviceId, deviceChangeRequest }
    : { displayName, email: student.email || "", accountStatus: "ACTIVE", registeredAt: { __timestamp: now }, updatedAt: { __timestamp: now }, authorizedDeviceId: adminAccount ? null : authorizedDeviceId, deviceChangeRequest: null };
  const write = existing
    ? { update: { name, fields: fsFields(data) }, updateMask: { fieldPaths: Object.keys(data) }, currentDocument: { updateTime: existing.updateTime } }
    : { update: { name, fields: fsFields(data) }, currentDocument: { exists: false } };
  const writes = [write];
  if (!adminAccount && deviceStatus === "PENDING" && current.authorizedDeviceId !== deviceId) {
    writes.push(auditWriteOperation(env, student, "DEVICE_CHANGE_REQUESTED", { targetUid: student.uid, deviceId }, now));
  } else if (!adminAccount && !current.authorizedDeviceId) {
    writes.push(auditWriteOperation(env, student, "DEVICE_FIRST_AUTHORIZED", { deviceId }, now));
  }
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  if (deviceStatus === "PENDING") return json({ ok: false, deviceStatus, error: "Este dispositivo está pendiente de autorización. Puedes seguir usando tu dispositivo previamente autorizado." }, 403);
  return json({ ok: true, uid: student.uid, deviceStatus, message: "Cuenta y dispositivo verificados correctamente." }, existing ? 200 : 201);
}

async function approveDeviceChange(request, env, actor) {
  requireJson(request);
  const body = await readJson(request);
  const uid = String(body.uid || "");
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid)) throw httpError("Cuenta de estudiante no válida.", 400);
  if (uid === actor.uid) throw httpError("No puedes modificar tu propio dispositivo desde esta función.", 403);
  const userDoc = await fsGet(env, "users", uid);
  const data = fromFsFields(userDoc.fields || {});
  const requestData = data.deviceChangeRequest || {};
  if (requestData.status !== "PENDING" || !validDeviceId(requestData.deviceId)) throw httpError("Esta cuenta no tiene una solicitud de cambio pendiente.", 409);
  const now = new Date().toISOString();
  const next = { ...data, authorizedDeviceId: requestData.deviceId, deviceChangeRequest: null, deviceUpdatedAt: { __timestamp: now }, updatedAt: { __timestamp: now } };
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes: [
    { update: { name: userDoc.name, fields: fsFields(next) }, updateMask: { fieldPaths: Object.keys(next) }, currentDocument: { updateTime: userDoc.updateTime } },
    auditWriteOperation(env, actor, "DEVICE_CHANGE_APPROVED", { targetUid: uid, targetEmail: String(data.email || "") }, now)
  ] }) });
  return json({ ok: true, message: "El nuevo dispositivo quedó autorizado." });
}

async function resetStudentDevice(request, env, actor) {
  requireJson(request);
  const body = await readJson(request);
  const uid = String(body.uid || "");
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid)) throw httpError("Cuenta de estudiante no válida.", 400);
  if (uid === actor.uid) throw httpError("No puedes restablecer tu propio dispositivo desde esta función.", 403);
  const userDoc = await fsGet(env, "users", uid);
  const data = fromFsFields(userDoc.fields || {});
  const now = new Date().toISOString();
  const next = { ...data, authorizedDeviceId: null, deviceChangeRequest: null, deviceUpdatedAt: { __timestamp: now }, updatedAt: { __timestamp: now } };
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes: [
    { update: { name: userDoc.name, fields: fsFields(next) }, updateMask: { fieldPaths: Object.keys(next) }, currentDocument: { updateTime: userDoc.updateTime } },
    auditWriteOperation(env, actor, "DEVICE_AUTHORIZATION_RESET", { targetUid: uid, targetEmail: String(data.email || "") }, now)
  ] }) });
  return json({ ok: true, message: "La autorización del dispositivo fue restablecida. El siguiente inicio de sesión autorizará el nuevo dispositivo." });
}

async function assertAuthorizedDevice(env, student, deviceId) {
  if (["OWNER", "CO-OWNER"].includes(student.role)) return;
  if (!validDeviceId(String(deviceId || ""))) throw httpError("No se pudo verificar este dispositivo. Inicia sesión desde tu dispositivo autorizado.", 403);
  let userData = {};
  try { userData = fromFsFields((await fsGet(env, "users", student.uid)).fields || {}); }
  catch (error) { if (error.status === 404) throw httpError("La cuenta todavía no tiene un dispositivo autorizado.", 403); throw error; }
  if (!userData.authorizedDeviceId || userData.authorizedDeviceId !== deviceId) {
    throw httpError("Este dispositivo no está autorizado para esta cuenta.", 403);
  }
}

async function getMyAccount(env, student, deviceId) {
  let userData = {};
  let membershipData = {};
  try { userData = fromFsFields((await fsGet(env, "users", student.uid)).fields || {}); }
  catch (error) { if (error.status !== 404) throw error; }
  try { membershipData = fromFsFields((await fsGet(env, "memberships", student.uid)).fields || {}); }
  catch (error) { if (error.status !== 404) throw error; }

  const adminAccount = ["OWNER", "CO-OWNER"].includes(student.role);
  const authorized = adminAccount || (validDeviceId(String(deviceId || "")) &&
    !!userData.authorizedDeviceId && userData.authorizedDeviceId === deviceId);
  const deviceStatus = adminAccount ? "AUTHORIZED" : (authorized ? "AUTHORIZED" :
    (userData.deviceChangeRequest?.status === "PENDING" &&
     userData.deviceChangeRequest?.deviceId === deviceId ? "PENDING" : "UNAUTHORIZED"));

  const membershipPlan = String(membershipData.plan || "FREE").toUpperCase();
  const storedStatus = String(membershipData.status || "INACTIVE").toUpperCase();
  const expiresAt = membershipData.expiresAt || null;
  const expiryDate = expiresAt ? new Date(expiresAt) : null;
  const expired = membershipPlan !== "VIP" && expiryDate && Number.isFinite(expiryDate.getTime()) && expiryDate <= new Date();
  const membershipStatus = storedStatus === "ACTIVE" && !expired ? "ACTIVE" : (expired ? "EXPIRED" : storedStatus);
  const membershipValid = membershipStatus === "ACTIVE" && ["PREMIUM", "VIP"].includes(membershipPlan);
  const effectivePlan = authorized && membershipValid ? membershipPlan : "FREE";

  return json({
    ok: true,
    accountStatus: String(userData.accountStatus || "ACTIVE"),
    deviceStatus,
    membership: {
      plan: membershipPlan,
      status: membershipStatus,
      expiresAt
    },
    membershipPlan,
    effectivePlan
  });
}

async function createCode(request, env, actor) {
  requireJson(request);
  const body = await readJson(request);
  const plan = String(body.plan || "").toUpperCase();
  const days = Number(body.durationDays);
  if (!["PREMIUM", "VIP"].includes(plan)) return json({ error: "El plan debe ser PREMIUM o VIP." }, 400);
  if (plan === "PREMIUM" && (!Number.isInteger(days) || days < 1 || days > 3650)) return json({ error: "La duración Premium debe estar entre 1 y 3650 días." }, 400);
  const expiresAt = body.redeemUntil ? new Date(body.redeemUntil) : null;
  if (body.redeemUntil && (!Number.isFinite(expiresAt.getTime()) || expiresAt <= new Date())) return json({ error: "La fecha límite de canje no es válida." }, 400);
  const code = makeCode();
  const id = await hashCode(code);
  const now = new Date().toISOString();
  const data = { plan, durationDays: plan === "VIP" ? null : days, status: "AVAILABLE", createdByUid: actor.uid, createdByEmail: actor.email, createdAt: { __timestamp: now }, redeemUntil: expiresAt ? { __timestamp: expiresAt.toISOString() } : null };
  const writes = [
    { update: { name: docName(env, "activationCodes", id), fields: fsFields(data) }, currentDocument: { exists: false } },
    auditWriteOperation(env, actor, "ACTIVATION_CODE_CREATED", { plan, durationDays: data.durationDays }, now)
  ];
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  return json({ code, plan, durationDays: data.durationDays, redeemUntil: expiresAt?.toISOString() || null, message: "Guarda este código: no volverá a mostrarse completo." }, 201);
}
async function listStudents(env, actor) {
  const base = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`;
  const queryCollection = async collectionId => {
    const rows = await fsRequest(env, base, {
      method: "POST",
      body: JSON.stringify({ structuredQuery: { from: [{ collectionId }], limit: 500 } })
    });
    return (rows || []).filter(row => row.document).map(row => ({
      id: row.document.name.split("/").pop(),
      data: fromFsFields(row.document.fields || {})
    }));
  };
  const [users, memberships] = await Promise.all([
    queryCollection("users"),
    queryCollection("memberships")
  ]);
  const membershipByUid = new Map(memberships.map(item => [item.id, item.data]));
  const students = users.map(({ id, data }) => {
    const membership = membershipByUid.get(id) || {};
    return {
      uid: id,
      name: String(data.displayName || data.name || "").slice(0, 120),
      email: String(data.email || "").slice(0, 254),
      accountStatus: String(data.accountStatus || "ACTIVE").slice(0, 40),
      plan: String(membership.plan || "FREE").slice(0, 20),
      membershipStatus: String(membership.status || "—").slice(0, 40),
      expiresAt: membership.expiresAt || null,
      deviceStatus: data.deviceChangeRequest?.status === "PENDING" ? "PENDING" : (data.authorizedDeviceId ? "AUTHORIZED" : "NOT_REGISTERED"),
      deviceChangeRequestedAt: data.deviceChangeRequest?.requestedAt || null
    };
  }).sort((a, b) => (a.name || a.email || a.uid).localeCompare(b.name || b.email || b.uid, "es"));
  const now = new Date().toISOString();
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, {
    method: "POST",
    body: JSON.stringify({ writes: [auditWriteOperation(env, actor, "ADMIN_STUDENTS_LISTED", { count: students.length }, now)] })
  });
  return json({ ok: true, students, count: students.length, limited: users.length >= 500 || memberships.length >= 500 });
}

async function setStudentFree(request, env, actor) {
  requireJson(request);
  const body = await readJson(request);
  const uid = String(body.uid || "");
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(uid)) throw httpError("Cuenta de estudiante no válida.", 400);
  if (uid === actor.uid) throw httpError("No puedes modificar tu propia membresía desde esta función.", 403);
  const userDoc = await fsGet(env, "users", uid);
  const userData = fromFsFields(userDoc.fields || {});
  const memberDoc = await fsGet(env, "memberships", uid).catch(error => {
    if (error.status === 404) return null;
    throw error;
  });
  const now = new Date().toISOString();
  const current = memberDoc ? fromFsFields(memberDoc.fields || {}) : {};
  const next = {
    ...current,
    plan: "FREE",
    status: "INACTIVE",
    expiresAt: null,
    updatedAt: { __timestamp: now },
    source: "ADMIN_RESET"
  };
  const writes = [
    memberDoc
      ? { update: { name: memberDoc.name, fields: fsFields(next) }, updateMask: { fieldPaths: Object.keys(next) }, currentDocument: { updateTime: memberDoc.updateTime } }
      : { update: { name: docName(env, "memberships", uid), fields: fsFields(next) }, currentDocument: { exists: false } },
    auditWriteOperation(env, actor, "ADMIN_MEMBERSHIP_RESET_FREE", { targetUid: uid, targetEmail: String(userData.email || "") }, now)
  ];
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes }) });
  return json({ ok: true, uid, plan: "FREE", status: "INACTIVE", expiresAt: null, message: "La membresía se cambió a FREE." });
}

async function listCodes(env) {
  const query = { structuredQuery: { from: [{ collectionId: "activationCodes" }], orderBy: [{ field: { fieldPath: "createdAt" }, direction: "DESCENDING" }], limit: 100 } };
  const rows = await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:runQuery`, { method: "POST", body: JSON.stringify(query) });
  const items = (rows || []).filter(x => x.document).map(x => ({ id: x.document.name.split("/").pop(), ...fromFsFields(x.document.fields) }));
  return json({ codes: items });
}
async function revokeCode(request, env, actor) {
  requireJson(request);
  const body = await readJson(request);
  const id = String(body.id || "");
  if (!/^[a-f0-9]{64}$/.test(id)) return json({ error: "Código no válido." }, 400);
  const doc = await fsGet(env, "activationCodes", id);
  const data = fromFsFields(doc.fields);
  if (data.status !== "AVAILABLE") return json({ error: "Solo se pueden revocar códigos disponibles." }, 409);
  const now = new Date().toISOString();
  const name = docName(env, "activationCodes", id);
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, { method: "POST", body: JSON.stringify({ writes: [
    { update: { name: docName(env, "activationCodes", id), fields: fsFields({ status: "REVOKED", revokedAt: { __timestamp: now }, revokedByUid: actor.uid }) }, updateMask: { fieldPaths: ["status", "revokedAt", "revokedByUid"] }, currentDocument: { updateTime: doc.updateTime } },
    auditWriteOperation(env, actor, "ACTIVATION_CODE_REVOKED", { codeId: id }, now)
  ] }) });
  return json({ ok: true });
}
async function redeemCode(request, env, student) {
  requireJson(request);
  const body = await readJson(request);
  await assertAuthorizedDevice(env, student, body.deviceId);
  const code = cleanCode(body.code);
  if (!/^MG-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]$/.test(code)) return json({ error: "Revisa el formato del código." }, 400);
  const id = await hashCode(code);
  const base = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
  const tx = await fsRequest(env, base + ":beginTransaction", { method: "POST", body: JSON.stringify({ options: { readWrite: {} } }) });
  const transaction = tx.transaction;
  try {
    const batch = await fsRequest(env, base + ":batchGet", { method: "POST", body: JSON.stringify({ documents: [docName(env, "activationCodes", id), docName(env, "memberships", student.uid)], transaction }) });
    const codeDoc = batch.find(x => x.found?.name?.endsWith("/activationCodes/" + id))?.found;
    const memberDoc = batch.find(x => x.found?.name?.endsWith("/memberships/" + student.uid))?.found;
    if (!codeDoc) throw httpError("El código no existe.", 404);
    const codeData = fromFsFields(codeDoc.fields);
    if (codeData.status !== "AVAILABLE") throw httpError("Este código ya fue utilizado o revocado.", 409);
    if (codeData.redeemUntil && new Date(codeData.redeemUntil) <= new Date()) throw httpError("El plazo para canjear este código terminó.", 410);
    const membership = memberDoc ? fromFsFields(memberDoc.fields) : {};
    const now = new Date();
    // Una membresía VIP activa es permanente y no puede degradarse con un código Premium.
    if (membership.plan === "VIP" && membership.status === "ACTIVE" && codeData.plan === "PREMIUM") {
      throw httpError("Tu membresía VIP ya es permanente; este código Premium no puede reemplazarla.", 409);
    }
    let expiresAt = null;
    if (codeData.plan === "PREMIUM") {
      const previous = membership.plan === "PREMIUM" && membership.status === "ACTIVE" && membership.expiresAt
        ? new Date(membership.expiresAt)
        : null;
      const baseDate = previous && Number.isFinite(previous.getTime()) && previous > now ? previous : now;
      expiresAt = new Date(baseDate.getTime() + Number(codeData.durationDays) * 86400000).toISOString();
    }
    const newMembership = { ...membership, plan: codeData.plan, status: "ACTIVE", activatedAt: { __timestamp: now.toISOString() }, updatedAt: { __timestamp: now.toISOString() }, source: "ACTIVATION_CODE" };
    if (codeData.plan === "VIP") newMembership.expiresAt = null;
    else newMembership.expiresAt = { __timestamp: expiresAt };
    const codeUpdate = { ...codeData, status: "REDEEMED", redeemedByUid: student.uid, redeemedByEmail: student.email || "", redeemedAt: { __timestamp: now.toISOString() } };
    const writes = [
      { update: { name: codeDoc.name, fields: fsFields(codeUpdate) }, updateMask: { fieldPaths: Object.keys(codeUpdate) }, currentDocument: { updateTime: codeDoc.updateTime } },
      memberDoc
        ? { update: { name: memberDoc.name, fields: fsFields(newMembership) }, updateMask: { fieldPaths: Object.keys(newMembership) }, currentDocument: { updateTime: memberDoc.updateTime } }
        : { update: { name: docName(env, "memberships", student.uid), fields: fsFields(newMembership) }, currentDocument: { exists: false } }
    ];
    const auditId = crypto.randomUUID();
    writes.push({ update: { name: docName(env, "auditLogs", auditId), fields: fsFields({ actorUid: student.uid, actorEmail: student.email || "", action: "ACTIVATION_CODE_REDEEMED", details: { codeId: id, plan: codeData.plan }, createdAt: { __timestamp: now.toISOString() } }) }, currentDocument: { exists: false } });
    await fsRequest(env, base + ":commit", { method: "POST", body: JSON.stringify({ writes, transaction }) });
    return json({ ok: true, plan: codeData.plan, expiresAt, message: codeData.plan === "VIP" ? "Acceso VIP activado permanentemente." : "Membresía Premium activada." });
  } catch (error) {
    await fsRequest(env, base + ":rollback", { method: "POST", body: JSON.stringify({ transaction }) }).catch(() => {});
    throw error;
  }
}
async function checkFirebaseConnection(env) {
  // Solo comprueba autenticación de servicio y permiso de lectura; no devuelve documentos.
  const base = `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents`;
  await fsRequest(env, base + ":runQuery", {
    method: "POST",
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId: "activationCodes" }],
        limit: 1
      }
    })
  });
  return json({ ok: true, service: "MediGuia activation API", firestore: "read_connected" });
}
async function checkFirestoreReadWrite(env) {
  // Prueba aislada: crea, lee y elimina un documento temporal sin tocar datos de estudiantes.
  const id = "check_" + crypto.randomUUID();
  const path = docPath(env, "_systemChecks", id);
  const marker = crypto.randomUUID();
  let created = false;
  try {
    await fsRequest(env, path, {
      method: "PATCH",
      body: JSON.stringify({
        fields: fsFields({
          marker,
          createdAt: { __timestamp: new Date().toISOString() },
          purpose: "temporary_permission_check"
        })
      })
    });
    created = true;
    const doc = await fsRequest(env, path);
    const fields = fromFsFields(doc.fields);
    if (fields.marker !== marker) throw new Error("La verificación de lectura no coincidió.");
    await fsRequest(env, path, { method: "DELETE" });
    created = false;
    return json({ ok: true, firestore: "read_write_delete" });
  } finally {
    if (created) await fsRequest(env, path, { method: "DELETE" }).catch(() => {});
  }
}

function safeContentPath(value) {
  const path = String(value || "").replace(/^\/+/, "");
  if (!path || path.length > 240 || path.includes("\\") || path.split("/").some(p => !p || p === "." || p === "..") || !/^[A-Za-z0-9._/-]+$/.test(path)) throw httpError("Ruta de contenido no válida.", 400);
  return path;
}
function freeContentAllowed(path) {
  return ["index.html","biologia.html","quimica.html","verbal.html","numerica.html"].includes(path) ||
    /^data\/(bio|quimica|verbal|numerica)-examen[1-3]\.html$/.test(path) ||
    ["party/party-timer.js","party/party-resultados.js","party/firebase-config.js","eval/eval-bots.js"].includes(path);
}
async function contentKey(env) {
  const raw = await crypto.subtle.digest("SHA-256", encoder.encode(String(env.FIREBASE_SERVICE_ACCOUNT_JSON || "")));
  return crypto.subtle.importKey("raw", raw, {name:"HMAC",hash:"SHA-256"}, false, ["sign","verify"]);
}
async function signContent(env, payload) {
  const body = b64urlText(JSON.stringify(payload));
  const sig = await crypto.subtle.sign("HMAC", await contentKey(env), encoder.encode(body));
  return body + "." + b64urlBytes(new Uint8Array(sig));
}
async function verifyContent(env, token) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) throw httpError("La sesión de contenido no es válida.",401);
  const ok = await crypto.subtle.verify("HMAC", await contentKey(env), decodeB64url(parts[1]), encoder.encode(parts[0]));
  if (!ok) throw httpError("La sesión de contenido no es válida.",401);
  let p;
  try { p = JSON.parse(new TextDecoder().decode(decodeB64url(parts[0]))); } catch { throw httpError("La sesión de contenido no es válida.",401); }
  if (!p.uid || !p.exp || p.exp <= Math.floor(Date.now()/1000) || !validDeviceId(p.deviceId)) throw httpError("La sesión venció. Vuelve a MediGuía para entrar.",401);
  return p;
}
async function resolveContentAccess(env, uid, role, deviceId, path) {
  if (role === "GUEST") {
    if (!String(uid || "").startsWith("guest:") || !validDeviceId(deviceId)) throw httpError("La sesión de invitado no es válida.",401);
    if (!freeContentAllowed(path)) throw httpError("Este contenido requiere una cuenta con membresía PLATINO o VIP.",403);
    return "FREE";
  }
  let user = {}, membership = {};
  try { user = fromFsFields((await fsGet(env,"users",uid)).fields || {}); } catch(e) { if(e.status !== 404) throw e; }
  try { membership = fromFsFields((await fsGet(env,"memberships",uid)).fields || {}); } catch(e) { if(e.status !== 404) throw e; }
  if (String(user.accountStatus || "ACTIVE").toUpperCase() !== "ACTIVE") throw httpError("La cuenta no está activa.",403);
  if (role === "CO-OWNER" && user.adminRole !== "CO-OWNER") throw httpError("Los permisos de CO-OWNER ya no están activos.",403);
  const admin = ["OWNER","CO-OWNER"].includes(role);
  const authorized = admin || (validDeviceId(deviceId) && user.authorizedDeviceId === deviceId);
  const pending = !admin && !authorized && user.deviceChangeRequest?.status === "PENDING" && user.deviceChangeRequest?.deviceId === deviceId;
  if (!authorized && !pending) throw httpError("Este dispositivo no está autorizado.",403);
  const plan = String(membership.plan || "FREE").toUpperCase();
  const expiry = membership.expiresAt ? new Date(membership.expiresAt) : null;
  const expired = plan !== "VIP" && expiry && Number.isFinite(expiry.getTime()) && expiry <= new Date();
  const active = membership.status === "ACTIVE" && !expired && ["PREMIUM","VIP"].includes(plan);
  const effective = admin ? "VIP" : (authorized && active ? plan : "FREE");
  if (effective === "FREE" && !freeContentAllowed(path)) throw httpError("Este contenido requiere una membresía Premium o VIP.",403);
  return effective;
}
function readContentCookie(request) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)mg_content=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}
function contentMime(path) {
  const ext = path.split(".").pop().toLowerCase();
  return ({html:"text/html; charset=utf-8",js:"text/javascript; charset=utf-8",mjs:"text/javascript; charset=utf-8",css:"text/css; charset=utf-8",json:"application/json; charset=utf-8",svg:"image/svg+xml",png:"image/png",jpg:"image/jpeg",jpeg:"image/jpeg",webp:"image/webp",woff:"font/woff",woff2:"font/woff2"})[ext] || "application/octet-stream";
}

async function createGuestSession(request, env) {
  requireJson(request);
  const body = await readJson(request);
  const deviceId = String(body.deviceId || "");
  if (!validDeviceId(deviceId)) throw httpError("No se pudo verificar este dispositivo.", 400);
  const guestId = crypto.randomUUID();
  const token = await signContent(env, {
    uid: "guest:" + guestId, role: "GUEST", guestId, deviceId,
    exp: Math.floor(Date.now()/1000) + 12 * 60 * 60
  });
  return json({ok:true, token, plan:"FREE", expiresIn:12*60*60});
}
async function createGuestContentTicket(request, env) {
  requireJson(request);
  const body = await readJson(request);
  const authorization = request.headers.get("authorization") || "";
  if (!authorization.startsWith("Bearer ")) throw httpError("Inicia como invitado para continuar.",401);
  const guest = await verifyContent(env, authorization.slice(7));
  if (guest.role !== "GUEST" || !guest.guestId) throw httpError("La sesión de invitado no es válida.",401);
  const deviceId = String(body.deviceId || "");
  const path = safeContentPath(body.path || "biologia.html");
  if (!validDeviceId(deviceId) || guest.deviceId !== deviceId) throw httpError("La sesión de invitado pertenece a otro dispositivo.",403);
  if (!freeContentAllowed(path)) throw httpError("Este contenido requiere una cuenta con membresía PLATINO o VIP.",403);
  const ticket = await signContent(env,{
    uid:guest.uid, role:"GUEST", guestId:guest.guestId, deviceId, path,
    exp:Math.floor(Date.now()/1000)+60
  });
  return json({ok:true,url:new URL("/content-start?ticket="+encodeURIComponent(ticket),request.url).toString(),plan:"FREE"});
}

async function createContentTicket(request, env, student) {
  requireJson(request);
  const body = await readJson(request);
  const deviceId = String(body.deviceId || "");
  const path = safeContentPath(body.path || "biologia.html");
  if (!validDeviceId(deviceId)) throw httpError("No se pudo verificar este dispositivo.",403);
  await resolveContentAccess(env,student.uid,student.role,deviceId,path);
  const ticket = await signContent(env,{uid:student.uid,role:student.role,deviceId,path,exp:Math.floor(Date.now()/1000)+60});
  return json({ok:true,url:new URL("/content-start?ticket="+encodeURIComponent(ticket),request.url).toString()});
}
async function startContentSession(request, env) {
  const url = new URL(request.url);
  const ticket = await verifyContent(env,url.searchParams.get("ticket"));
  const path = safeContentPath(ticket.path);
  await resolveContentAccess(env,ticket.uid,ticket.role,ticket.deviceId,path);
  const session = await signContent(env,{uid:ticket.uid,role:ticket.role,deviceId:ticket.deviceId,exp:Math.floor(Date.now()/1000)+14400});
  const target = new URL("/content/examenes/"+path.split("/").map(encodeURIComponent).join("/"),url.origin);
  return new Response(null,{status:302,headers:{
    "location":target.toString(),
    "set-cookie":"mg_content="+encodeURIComponent(session)+"; HttpOnly; Secure; SameSite=Lax; Path=/content; Max-Age=14400",
    "cache-control":"no-store"
  }});
}
async function serveProtectedContent(request, env) {
  const prefix="/content/examenes/";
  const path=safeContentPath(decodeURIComponent(new URL(request.url).pathname.slice(prefix.length)));
  const session=await verifyContent(env,readContentCookie(request));
  await resolveContentAccess(env,session.uid,session.role,session.deviceId,path);
  const object=await env.EXAMS_BUCKET.get("examenes/"+path);
  if(!object) return json({error:"El contenido solicitado no existe."},404);
  const headers=new Headers({
    "content-type":object.httpMetadata?.contentType || contentMime(path),
    "cache-control":"private, no-store, max-age=0",
    "x-content-type-options":"nosniff",
    "referrer-policy":"same-origin",
    "vary":"Cookie"
  });
  if(path.endsWith(".html")) headers.set("content-security-policy","frame-ancestors 'self'");
  return new Response(object.body,{status:200,headers});
}
async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join("");
}
async function migrateExamsBatch(request, env) {
  if(!env.EXAMS_BUCKET) throw httpError("El bucket R2 no está vinculado al Worker.",503);
  const url=new URL(request.url);
  const offset=Math.max(0,Math.floor(Number(url.searchParams.get("offset") || 0)));
  const files=["Hard/factor-n-hard.html","Hard/numerica-hard-1.html","Hard/numerica-hard-10.html","Hard/numerica-hard-11.html","Hard/numerica-hard-12.html","Hard/numerica-hard-13.html","Hard/numerica-hard-14.html","Hard/numerica-hard-15.html","Hard/numerica-hard-16.html","Hard/numerica-hard-17.html","Hard/numerica-hard-2.html","Hard/numerica-hard-3.html","Hard/numerica-hard-4.html","Hard/numerica-hard-5.html","Hard/numerica-hard-6.html","Hard/numerica-hard-7.html","Hard/numerica-hard-8.html","Hard/numerica-hard-9.html","README.md","Simulador de habilidades.html","Simulador/Multiplayer.html","Simulador/Numerica.html","Simulador/Resultados.html","Simulador/Verbal.html","Simulador/firebase.js","Simulador/multiplayer.js","Simulador/resultados.js","Simulador/sala.js","banco/mate.json","biologia.html","data/bio-examen1.html","data/bio-examen10.html","data/bio-examen2.html","data/bio-examen3.html","data/bio-examen4.html","data/bio-examen5.html","data/bio-examen6.html","data/bio-examen7.html","data/bio-examen8.html","data/bio-examen9.html","data/clase-nomenclatura.html","data/estequiometria.html","data/nomenclatura.html","data/numerica-examen1.html","data/numerica-examen10.html","data/numerica-examen11.html","data/numerica-examen12.html","data/numerica-examen13.html","data/numerica-examen14.html","data/numerica-examen15.html","data/numerica-examen16.html","data/numerica-examen17.html","data/numerica-examen2.html","data/numerica-examen3.html","data/numerica-examen4.html","data/numerica-examen5.html","data/numerica-examen6.html","data/numerica-examen7.html","data/numerica-examen8.html","data/numerica-examen9.html","data/numerica-factorN.html","data/quimica-examen1.html","data/quimica-examen2.html","data/quimica-examen3.html","data/quimica-examen4.html","data/quimica-examen5.html","data/quimica-examen6.html","data/quimica-examen7.html","data/quimica-examen8.html","data/quimica-examen9.html","data/resultadosall.html","data/resultadosall.js","data/verbal-examen1.html","data/verbal-examen10.html","data/verbal-examen11.html","data/verbal-examen12.html","data/verbal-examen13.html","data/verbal-examen14.html","data/verbal-examen15.html","data/verbal-examen16.html","data/verbal-examen2.html","data/verbal-examen3.html","data/verbal-examen4.html","data/verbal-examen5.html","data/verbal-examen6.html","data/verbal-examen7.html","data/verbal-examen8.html","data/verbal-examen9.html","eval/eval-bots.js","eval/mate-eval-1.html","eval/mate-eval-10.html","eval/mate-eval-2.html","eval/mate-eval-3.html","eval/mate-eval-4.html","eval/mate-eval-5.html","eval/mate-eval-6.html","eval/mate-eval-7.html","eval/mate-eval-8.html","eval/mate-eval-9.html","eval/resultados.html","eval/resultados.js","eval/verbal-eval-1.html","eval/verbal-eval-10.html","eval/verbal-eval-11.html","eval/verbal-eval-12.html","eval/verbal-eval-13.html","eval/verbal-eval-14.html","eval/verbal-eval-15.html","eval/verbal-eval-16.html","eval/verbal-eval-2.html","eval/verbal-eval-3.html","eval/verbal-eval-4.html","eval/verbal-eval-5.html","eval/verbal-eval-6.html","eval/verbal-eval-7.html","eval/verbal-eval-8.html","eval/verbal-eval-9.html","index.html","matematicas.html","party/firebase-config.js","party/party-resultados.js","party/party-timer.js","party/party.html","quimica.html","test_conexion.txt","verbal.html"].map(path=>({path}));
  if(files.length!==126) throw httpError("El inventario cambió: se esperaban 126 archivos. No se modificó el repositorio.",409);
  const batch=files.slice(offset,offset+10);
  let copied=0, skipped=0;
  const changedFiles=[];
  for(const file of batch) {
    const raw=await fetch("https://raw.githubusercontent.com/Emanuel2881/Ex-menes-virtuales/main/"+file.path.split("/").map(encodeURIComponent).join("/"));
    if(!raw.ok) throw httpError("No se pudo descargar "+file.path+" desde GitHub.",502);
    const bytes=await raw.arrayBuffer();
    const sourceHash=await sha256Hex(bytes);
    const production=await env.EXAMS_BUCKET.get("examenes/"+file.path);
    const backup=await env.EXAMS_BUCKET.get("respaldo/examenes/"+file.path);
    const productionHash=production?await sha256Hex(await production.arrayBuffer()):null;
    const backupHash=backup?await sha256Hex(await backup.arrayBuffer()):null;
    if(productionHash===sourceHash && backupHash===sourceHash) {
      skipped++;
      continue;
    }
    const type=contentMime(file.path);
    const metadata={httpMetadata:{contentType:type,cacheControl:"private, no-store"},customMetadata:{source:"Emanuel2881/Ex-menes-virtuales",sourcePath:file.path,sha256:sourceHash}};
    await env.EXAMS_BUCKET.put("examenes/"+file.path,bytes,metadata);
    await env.EXAMS_BUCKET.put("respaldo/examenes/"+file.path,bytes,{...metadata,customMetadata:{...metadata.customMetadata,backup:"true"}});
    copied++;
    changedFiles.push(file.path);
  }
  const next=offset+batch.length;
  return json({ok:true,copied,skipped,total:files.length,checked:batch.length,changedFiles,nextOffset:next<files.length?next:null,message:next<files.length?"Lote revisado. Continúa con el siguiente offset.":"Revisión y sincronización completadas."});
}


const WHATSAPP_PRIMARY = "50242402915";
async function getWhatsAppSettings(env) {
  try {
    const doc = await fsGet(env, "siteSettings", "whatsapp");
    const data = fromFsFields(doc.fields || {});
    return { secondaryEnabled: data.secondaryEnabled === true };
  } catch (error) {
    if (error.status === 404) return { secondaryEnabled: false };
    throw error;
  }
}
async function publicWhatsAppOptions(env) {
  const settings = await getWhatsAppSettings(env);
  return json({
    ok: true,
    options: [
      { id: "primary", label: "WhatsApp 1", phone: WHATSAPP_PRIMARY },
      ...(settings.secondaryEnabled && env.WHATSAPP_SECONDARY ? [{ id: "secondary", label: "WhatsApp 2", phone: String(env.WHATSAPP_SECONDARY).replace(/\D/g, "") }] : [])
    ]
  });
}
async function adminGetWhatsAppSettings(env, actor) {
  ownerOnly(actor);
  const settings = await getWhatsAppSettings(env);
  return json({
    ok: true,
    secondaryEnabled: settings.secondaryEnabled,
    primaryPhone: WHATSAPP_PRIMARY,
    secondaryPhone: env.WHATSAPP_SECONDARY ? String(env.WHATSAPP_SECONDARY).replace(/\D/g, "") : "",
    secondaryConfigured: Boolean(env.WHATSAPP_SECONDARY)
  });
}
async function adminSetWhatsAppSettings(request, env, actor) {
  ownerOnly(actor);
  requireJson(request);
  const body = await readJson(request);
  if (typeof body.secondaryEnabled !== "boolean") throw httpError("La configuración de WhatsApp no es válida.", 400);
  if (body.secondaryEnabled && !env.WHATSAPP_SECONDARY) throw httpError("Primero configura el secreto WHATSAPP_SECONDARY en Cloudflare Workers.", 503);
  const now = new Date().toISOString();
  const name = docName(env, "siteSettings", "whatsapp");
  let existing = null;
  try { existing = await fsGet(env, "siteSettings", "whatsapp"); }
  catch (error) { if (error.status !== 404) throw error; }
  const fields = {
    secondaryEnabled: body.secondaryEnabled,
    updatedAt: { __timestamp: now },
    updatedByUid: actor.uid,
    updatedByEmail: actor.email || ""
  };
  const write = existing
    ? { update: { name, fields: fsFields(fields) }, updateMask: { fieldPaths: Object.keys(fields) }, currentDocument: { updateTime: existing.updateTime } }
    : { update: { name, fields: fsFields(fields) }, currentDocument: { exists: false } };
  await fsRequest(env, `https://firestore.googleapis.com/v1/projects/${env.FIREBASE_PROJECT_ID}/databases/(default)/documents:commit`, {
    method: "POST",
    body: JSON.stringify({ writes: [
      write,
      auditWriteOperation(env, actor, "WHATSAPP_SECONDARY_VISIBILITY_CHANGED", { secondaryEnabled: body.secondaryEnabled }, now)
    ] })
  });
  return json({ ok: true, secondaryEnabled: body.secondaryEnabled });
}

function corsHeaders(request, env) {
  const origin = request.headers.get("origin") || "";
  const allowed = [env.SITE_ORIGIN, env.ADMIN_ORIGIN].filter(Boolean);
  if (allowed.includes(origin)) return { "access-control-allow-origin": origin, "access-control-allow-methods": "GET,POST,OPTIONS", "access-control-allow-headers": "Authorization,Content-Type,X-MediGuia-Device", "vary": "Origin" };
  return {};
}
export default {
  async fetch(request, env) {
    const cors = corsHeaders(request, env);
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const url = new URL(request.url);
    try {
      let response;

      if (url.pathname === "/whatsapp-options" && request.method === "GET") response = await publicWhatsAppOptions(env);
      else if (url.pathname === "/admin/whatsapp-settings" && request.method === "GET") {
        const actor = await authenticate(request, env, true);
        ownerOnly(actor);
        response = await adminGetWhatsAppSettings(env, actor);
      }
      else if (url.pathname === "/admin/whatsapp-settings" && request.method === "POST") {
        const actor = await authenticate(request, env, true);
        ownerOnly(actor);
        response = await adminSetWhatsAppSettings(request, env, actor);
      }
      else if (url.pathname === "/health" && request.method === "GET") response = json({ ok: true, service: "MediGuia activation API" });
      else if (url.pathname === "/health/firebase" && request.method === "GET") {
        await authenticate(request, env, true);
        try { response = await checkFirebaseConnection(env); }
        catch (error) {
          // No exponer detalles internos de Google ni de la cuenta de servicio.
          response = json({ ok: false, error: "No se pudo verificar la conexión con Firestore." }, 503);
        }
      }
      else if (url.pathname === "/coowners/accept" && request.method === "POST") {
        let actor;
        try {
          actor = await authenticate(request, env, false);
        } catch (error) {
          console.error("COOWNER_AUTHENTICATION_FAILURE", error.status || 500, error.message || "");
          throw httpError("No se pudo validar la sesión de Firebase para aceptar la invitación.", error.status || 500);
        }
        response = await acceptCoOwnerInvitation(request, env, actor);
      }
      else if (url.pathname === "/admin/coowners" && request.method === "GET") { const actor = await authenticate(request, env, true); ownerOnly(actor); response = await listCoOwners(env); }
      else if (url.pathname === "/admin/coowners/invitations" && request.method === "POST") { const actor = await authenticate(request, env, true); ownerOnly(actor); response = await createCoOwnerInvitation(env, actor); }
      else if (url.pathname === "/admin/coowners/invitations/revoke" && request.method === "POST") { const actor = await authenticate(request, env, true); ownerOnly(actor); const body = await readJson(request); response = await revokeCoOwnerInvitation(env, actor, body.id); }
      else if (url.pathname === "/admin/coowners/revoke" && request.method === "POST") { const actor = await authenticate(request, env, true); ownerOnly(actor); const body = await readJson(request); response = await revokeCoOwner(env, actor, body.uid); }
      else if (url.pathname === "/admin/diagnostics/firestore" && request.method === "POST") {
        await authenticate(request, env, true);
        try { response = await checkFirestoreReadWrite(env); }
        catch (error) {
          // No exponer detalles internos de Google ni de la cuenta de servicio.
          response = json({ ok: false, error: "La prueba de lectura y escritura de Firestore falló." }, 503);
        }
      }
      else if (url.pathname === "/admin/migrate-exams" && request.method === "POST") { await authenticate(request, env, true); response = await migrateExamsBatch(request, env); }
      else if (url.pathname === "/guest/session" && request.method === "POST") response = await createGuestSession(request, env);
      else if (url.pathname === "/guest/content-ticket" && request.method === "POST") response = await createGuestContentTicket(request, env);
      else if (url.pathname === "/content-ticket" && request.method === "POST") response = await createContentTicket(request, env, await authenticate(request, env, false));
      else if (url.pathname === "/content-start" && request.method === "GET") response = await startContentSession(request, env);
      else if (url.pathname.startsWith("/content/examenes/") && request.method === "GET") response = await serveProtectedContent(request, env);
      else if (url.pathname === "/admin/memberships/set-free" && request.method === "POST") response = await setStudentFree(request, env, await authenticate(request, env, true));
      else if (url.pathname === "/admin/devices/approve" && request.method === "POST") response = await approveDeviceChange(request, env, await authenticate(request, env, true));
      else if (url.pathname === "/admin/devices/reset" && request.method === "POST") response = await resetStudentDevice(request, env, await authenticate(request, env, true));
      else if (url.pathname === "/admin/students" && request.method === "GET") {
        const actor = await authenticate(request, env, true);
        try { response = await listStudents(env, actor); }
        catch (error) {
          response = json({ ok: false, error: "No se pudieron consultar las cuentas de estudiantes en Firestore." }, 503);
        }
      }
      else if (url.pathname === "/users/register" && request.method === "POST") response = await registerStudent(request, env, await authenticate(request, env, false));
      else if (url.pathname === "/me" && request.method === "GET") response = await getMyAccount(env, await authenticate(request, env, false), request.headers.get("x-mediguia-device"));
      else if (url.pathname === "/admin/codes" && request.method === "POST") response = await createCode(request, env, await authenticate(request, env, true));
      else if (url.pathname === "/admin/codes" && request.method === "GET") { await authenticate(request, env, true); response = await listCodes(env); }
      else if (url.pathname === "/admin/codes/revoke" && request.method === "POST") response = await revokeCode(request, env, await authenticate(request, env, true));
      else if (url.pathname === "/redeem" && request.method === "POST") response = await redeemCode(request, env, await authenticate(request, env, false));
      else response = json({ error: "Ruta no encontrada." }, 404);
      const headers = new Headers(response.headers);
      for (const [k, v] of Object.entries(cors)) headers.set(k, v);
      return new Response(response.body, { status: response.status, headers });
    } catch (error) {
      const status = error.status || (error.message?.includes("Inicia sesión") || error.message?.includes("Sesión de Firebase") || error.message?.includes("Token inválido") || error.message?.includes("Firma") ? 401 : 500);
      const failure = json({ error: error.message || "Error interno." }, status);
      const headers = new Headers(failure.headers);
      for (const [k, v] of Object.entries(cors)) headers.set(k, v);
      return new Response(failure.body, { status: failure.status, headers });
    }
  }
};
