# @dotrino/verifier

Protocolo de **verificación de identidad** de Dotrino: prueba pública bidireccional (estilo
Keybase) + atestación `op:'verify'` firmada por un **verificador-tercero federado**.

Principios (ver `dotrino-reputation/docs/federacion-confianza.md`):

- **Verificado ≠ revelar.** El badge prueba "esta identidad controla X"; el dato (el handle,
  el correo) **no se expone** salvo opt-in (`reveal`).
- **El verificador es un tercero que firma.** Un auto-badge no vale: otra identidad (un
  verificador) chequea la prueba pública y firma la atestación.
- **Cualquiera puede ser verificador** corriendo esta misma app; Dotrino corre su bot, sin
  privilegio. La confianza del badge sale del web-of-trust sobre el emisor (`aggregateTrust`
  de `@dotrino/reputation`).
- No reimplementa cripto: usa `@dotrino/identity/capabilities` (ECDSA P-256 +
  `canonicalStringify`), el mismo formato de firma que `@dotrino/reputation`.

## Flujo (redes / web, auto-verificable)

```js
import { makeProof, verifyProof, signVerification, verifyVerification, proofUrls } from '@dotrino/verifier'

// 1) El USUARIO arma la prueba con su vault y la publica en su cuenta/sitio público.
const { token, urls } = await makeProof({
  pubkey,                                   // JWK público del usuario
  sign: (d) => identity.signData(d).then(r => r.signature),
  service: 'web',                           // 'web' | 'github'
  handle: 'alice.com'
})
// → publica `token` en proofUrls('web','alice.com')[0]  (https://alice.com/.well-known/dotrino.txt)

// 2) El VERIFICADOR baja esa URL pública (Worker, por CORS), valida y firma la atestación.
const page = await fetchPublic(urls[0])
const vp = await verifyProof({ text: page, pubkey, service: 'web', handle: 'alice.com' })
if (vp.ok) {
  const att = await signVerification({
    verifierKey, verifierPubkey,            // identidad del verificador
    sub: pubkey, service: 'web', handle: 'alice.com'
    // reveal: true   ← opt-in; por defecto NO expone el handle
  })
  // → publicar `att` en reputation.dotrino.com (op:'verify')
}

// 3) El PERFIL valida la firma del verificador; el PESO lo da aggregateTrust(att.iss).
const ok = (await verifyVerification(att)).ok
```

## API

- `makeProof({ pubkey, sign, service, handle })` → `{ claim, token, urls, line }`
- `parseProof(text)` → `{ claim, sig } | null`
- `verifyProof({ text, pubkey, service, handle })` → `{ ok, reason?, claim? }` (`reason`: `proof-not-found`, `wrong-service`, `handle-mismatch`, `wrong-identity` o `bad-proof-signature`)
- `signVerification({ verifierKey, verifierPubkey, sub, service, handle, reveal?, ttlMs?, proofUrl?, aud?, claim?, claims? })` → atestación `op:'verify'`
- `verifyVerification(att, { audience? })` → `{ ok, reason? }` (`reason`: `bad-shape`, `no-audience`, `wrong-audience`, `expired` o `bad-verifier-signature`)
- `proofUrls(service, handle)`, `normHandle(service, handle)`, `isSupportedService(service)`, `SERVICES`
- `makeChallengeCode()` → `'DT-7K2QXM'`: código de un solo uso para verificar por un canal donde el usuario escribe (el chat de un directo). Sin `0/O`, `1/I/L` ni `U`.
- `findChallengeCode(text)` → el código en mayúsculas, o `null`.
- `verifyDnsTxt({ domain, expected, resolveTxt? })` → `{ ok, reason? }`: ¿el dominio publica ese registro TXT? (`reason`: `no-record` o `dns-error:<código>`). Lo usa [`dotrino-names`](https://github.com/imdotrino/dotrino-names) para que un dominio real solo lo tenga su dueño.

Servicios: **`web`** (dominio, prueba en `/.well-known/dotrino.txt`), **`github`** (README del
repo de perfil), **`directory`** (el directorio de una empresa) y **`tiktok`** (código dicho en
el chat de un directo). X/LinkedIn requieren
login/scraping → más adelante.

### `directory` no funciona como los otros dos, y conviene ver por qué

En `web` y `github` la prueba es **pública**: cualquiera la baja y comprueba, y el
verificador solo mira. En `directory` no hay nada que bajar — quien comprueba es el propio
servicio de la empresa hablando con su Active Directory, y lo que firma es el resultado de
esa conversación. De ahí las tres diferencias: no tiene `urls`, su atestación dice
`claim: 'member'` (pertenencia) en vez de `controls`, y lleva `claims` con lo que la
aplicación necesita para decidir (`upn`, `groups`). Lo usa
[`dotrino-ad-integration`](https://github.com/imdotrino/dotrino-ad-integration).

### `tiktok`: un código en el chat del directo

TikTok no deja leer un perfil sin scraping, así que no hay prueba pública que bajar. Lo que prueba
el control es que **solo el dueño de una cuenta puede comentar con ella**. El verificador (el
agente que lee el directo, `dotrino-tiktok-live`) le da al usuario un código
(`makeChallengeCode`) por un mensaje sellado; el usuario lo escribe en el chat; el agente lo ve
(`findChallengeCode`) con el `userId` de quien lo escribió y firma el enlace. El handle es el
**`userId` numérico**, que no cambia al cambiar el nombre de usuario.

El enlace cuenta↔perfil lo guarda **el verificador**, no el registro: en el registro va solo
«verificado en TikTok» (`verify` de `@dotrino/reputation` ≥ 0.13.0, sin handle), y se deshace con
`unverify`, que firma el verificado o el verificador.

### El destinatario (`aud`)

`signVerification({ aud })` marca **para quién** vale una atestación, y
`verifyVerification(att, { audience })` lo exige. Sin él, un respaldo firmado para el chat
de la empresa sirve igual ante cualquier otra aplicación que lo acepte — el mismo agujero
que se cerró en el resto del ecosistema. Y si esperas destinatario, una atestación que no
lo trae **no vale**: aceptarla es el agujero otra vez.

MIT.
