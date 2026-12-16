# MediGuía Activation API (Cloudflare Worker)

Servicio backend para generar, consultar, revocar y canjear códigos de activación Premium/VIP.

## Seguridad

- Firebase ID tokens se verifican con las claves públicas de Firebase Authentication.
- Las rutas administrativas exigen el custom claim `role` igual a `OWNER` o `CO-OWNER`.
- El código se almacena como SHA-256; el texto completo se devuelve una sola vez al crearlo.
- El canje usa una transacción de Firestore para impedir que el mismo código se aplique dos veces.
- La cuenta de servicio nunca se incluye en el repositorio ni en el navegador.

## Configuración local / Cloudflare

1. Instala Wrangler en un equipo con Node.js: `npm install -g wrangler`.
2. Inicia sesión en Cloudflare: `wrangler login`.
3. Configura el secreto con el JSON completo de una cuenta de servicio de Google que tenga permisos mínimos necesarios sobre Firestore:
   `wrangler secret put FIREBASE_SERVICE_ACCOUNT_JSON`
4. Pega el JSON en el terminal seguro cuando Wrangler lo solicite. **Nunca lo pegues en GitHub, en el chat ni en un archivo del sitio web.**
5. Despliega desde esta carpeta: `wrangler deploy`.
6. Prueba `GET /health` y guarda la URL del Worker.
7. Configura esa URL como endpoint en el panel y en el sitio público cuando se integren las interfaces.

## Endpoints

- `GET /health`: comprobación básica.
- `POST /admin/codes`: requiere Firebase ID token de OWNER/CO-OWNER. JSON: `{"plan":"PREMIUM","durationDays":30,"redeemUntil":"2027-01-31T23:59:59.000Z"}`. Para VIP: `{"plan":"VIP"}`.
- `GET /admin/codes`: lista hasta 100 códigos; requiere OWNER/CO-OWNER.
- `POST /admin/codes/revoke`: JSON: `{"id":"<hash interno>" }`; requiere OWNER/CO-OWNER.
- `POST /redeem`: requiere sesión Firebase del estudiante. JSON: `{"code":"MG-XXXX-XXXX-X"}`.

## Firestore

Colecciones utilizadas: `activationCodes`, `memberships`, `auditLogs`.

Los documentos de códigos usan el hash SHA-256 como ID y registran creador, estado y datos de canje. Los documentos de membresía se guardan en `memberships/{uid}`.

## Nota de revisión

Antes de usar en producción, probar con un proyecto Firebase de prueba: generación concurrente, código expirado, revocado, doble canje simultáneo, membresía Premium vigente, Premium vencida y VIP. Mantener reglas de Firestore cerradas al cliente para `activationCodes` y `auditLogs`.
