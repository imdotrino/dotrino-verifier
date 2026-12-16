/**
 * @dotrino/verifier — protocolo de verificación de identidad de Dotrino.
 *
 * Modelo (ver dotrino-reputation/docs/federacion-confianza.md):
 *  - **Verificado ≠ revelar.** El badge prueba "esta identidad controla X"; el dato (handle)
 *    NO se expone salvo opt-in (`reveal`).
 *  - **El verificador es un tercero que FIRMA.** No es el usuario quien se auto-verifica: un
 *    verificador (otra identidad) chequea la prueba pública y firma una atestación `op:'verify'`.
 *  - **Cualquiera puede ser verificador** (corre esta misma app); Dotrino corre su bot, sin
 *    privilegio. La confianza del badge sale del web-of-trust sobre el `iss` (`aggregateTrust`).
 *
 * Flujo (redes/web, auto-verificable estilo Keybase, BIDIRECCIONAL):
 *  1. El usuario arma una PRUEBA firmada con su vault: `makeProof({ pubkey, sign, service, handle })`.
 *  2. La publica en su cuenta/sitio PÚBLICO, en una URL que SOLO el dueño del handle controla
 *     (`proofUrls(service, handle)` → p. ej. `https://<dominio>/.well-known/dotrino.txt`).
 *  3. El verificador baja esa URL (un Worker, porque el navegador no puede por CORS), valida la
 *     prueba (`verifyProof`) y, si pasa, firma la atestación (`signVerification`).
 *  4. El perfil valida la firma del verificador (`verifyVerification`) y pinta el badge; el PESO
 *     lo da `aggregateTrust(iss)` en `@dotrino/reputation`.
 *
 * No reimplementa cripto: usa `@dotrino/identity/capabilities` (ECDSA P-256 + canonicalStringify),
 * el MISMO formato de firma que `@dotrino/reputation` → la atestación entra por su path existente.
 */
import { signWithDevice, verifyDeviceSig, pubkeyId } from '@dotrino/identity/capabilities'

/**
 * @typedef {'directory' | 'web' | 'github' | 'tiktok'} ServiceName
 *
 * @typedef {object} Service
 * @property {string} label
 * @property {(h: unknown) => string} norm            normaliza el handle
 * @property {((h: string) => string[]) | null} urls   dónde se publica la prueba (`null`: no hay nada que bajar)
 *
 * @typedef {object} ProofClaim   lo que firma el usuario y publica
 * @property {number} v
 * @property {string} sub         pubkeyId de su identidad
 * @property {string} svc
 * @property {string} handle
 * @property {number} ts
 *
 * @typedef {object} Verification   la atestación `op:'verify'` que firma el verificador
 * @property {'verify'} op
 * @property {string} iss           JWK público del verificador
 * @property {string} sub           JWK público del verificado
 * @property {string} ch            servicio
 * @property {string} claim         `controls` | `member`
 * @property {number} ts
 * @property {string} [aud]
 * @property {number} [exp]
 * @property {{ handle: string, proofUrl?: string }} [reveal]
 * @property {object} [claims]
 * @property {string} [sig]
 */

const PROOF_TAG = 'dotrino-verify:'
/** @param {string} s */
const enc = (s) => new TextEncoder().encode(s)

// ----- base64url sobre UTF-8 (browser + node) -----
/** @param {Uint8Array} bytes @returns {string} */
function b64url (bytes) {
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
/** @param {string} s @returns {Uint8Array} */
function unb64url (s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='
  const bin = atob(s); const a = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i)
  return a
}
/** @param {unknown} obj */
const encJson = (obj) => b64url(enc(JSON.stringify(obj)))
/** @param {string} s */
const decJson = (s) => JSON.parse(new TextDecoder().decode(unb64url(s)))

// ----- servicios soportados (la URL de prueba se DERIVA del handle → liga URL↔handle) -----
// Solo servicios donde la URL de la prueba la controla únicamente el dueño del handle. X/LinkedIn
// (scraping/ToS/login) quedan para después; aquí: web (dominio) y GitHub (repo perfil del usuario).
/** @type {Record<ServiceName, Service>} */
export const SERVICES = {
  /**
   * EL DIRECTORIO DE UNA EMPRESA (Active Directory, Entra ID, un LDAP…).
   *
   * Es distinto de los demás y conviene entender por qué: en `web` y `github` la prueba es
   * PÚBLICA y cualquiera puede bajarla —el verificador solo mira—. Aquí no hay nada que
   * bajar: quien comprueba es el propio servicio de la empresa, hablando con su directorio,
   * y lo que firma es el resultado de esa comprobación.
   *
   * De ahí salen dos diferencias: no tiene `urls` (no hay prueba que descargar) y su
   * atestación dice `member`, no `controls` — afirma pertenencia, no control de un handle.
   */
  directory: {
    label: 'Directorio de la empresa',
    norm: (h) => String(h || '').trim().toLowerCase(),
    urls: null
  },
  web: {
    label: 'Sitio web',
    norm: (h) => String(h || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''),
    urls: (h) => [`https://${h}/.well-known/dotrino.txt`]
  },
  /**
   * TIKTOK, por un código dicho en el chat de un directo.
   *
   * Como `directory`, no hay prueba pública que bajar: TikTok no deja leer un perfil sin
   * scraping. Lo que prueba el control es que solo el dueño de la cuenta puede comentar con
   * ella. El verificador (el agente que lee el directo) da al usuario un código
   * (`makeChallengeCode`), el usuario lo escribe en el chat, y el agente firma lo que vio.
   *
   * El handle es el `userId` NUMÉRICO de TikTok, no el nombre de usuario: ese se cambia y el `userId` no.
   */
  tiktok: {
    label: 'TikTok',
    norm: (h) => String(h ?? '').trim(),
    urls: null
  },
  github: {
    label: 'GitHub',
    norm: (h) => String(h || '').trim().toLowerCase().replace(/^@/, '').replace(/^https?:\/\/github\.com\//, '').replace(/\/.*$/, ''),
    // La prueba va en el README del repo de perfil del usuario (github.com/<h>/<h>), que solo <h> controla.
    urls: (h) => [
      `https://raw.githubusercontent.com/${h}/${h}/HEAD/README.md`,
      `https://raw.githubusercontent.com/${h}/${h}/main/README.md`,
      `https://raw.githubusercontent.com/${h}/${h}/master/README.md`
    ]
  }
}

/**
 * @param {string} service
 * @returns {service is ServiceName}
 */
export function isSupportedService (service) { return Object.hasOwn(SERVICES, service) }
/**
 * El handle tal como lo compara el servicio (minúsculas, sin `https://`, sin `@`…).
 * @param {string} service
 * @param {unknown} handle
 * @returns {string}
 */
export function normHandle (service, handle) {
  const s = isSupportedService(service) ? SERVICES[service] : null
  return s ? s.norm(handle) : String(handle || '').trim().toLowerCase()
}
/**
 * URLs públicas (derivadas del handle) donde el verificador buscará la prueba. El directorio
 * de una empresa no tiene prueba que bajar: lista vacía.
 * @param {string} service
 * @param {unknown} handle
 * @returns {string[]}
 */
export function proofUrls (service, handle) {
  const s = isSupportedService(service) ? SERVICES[service] : null
  return s && s.urls ? s.urls(s.norm(handle)) : []
}

/**
 * Arma la prueba que el usuario PUBLICA. `sign(dataObj)` debe firmar `canonicalStringify(dataObj)`
 * con la identidad del usuario y devolver la firma base64 (p. ej. `identity.signData(d).signature`
 * en el browser, o `signWithDevice` en node). `pubkey` = JWK string de la identidad del usuario.
 * @param {{ pubkey: string, sign: (claim: ProofClaim) => Promise<string> | string, service: string, handle: string }} args
 * @returns {Promise<{ claim: ProofClaim, token: string, urls: string[], line: string }>}  `token`/`line` es lo que se publica.
 */
export async function makeProof ({ pubkey, sign, service, handle }) {
  if (!isSupportedService(service)) throw new Error('unsupported service: ' + service)
  if (typeof sign !== 'function') throw new Error('sign() is required')
  const claim = { v: 1, sub: await pubkeyId(pubkey), svc: service, handle: normHandle(service, handle), ts: Date.now() }
  const signature = await sign(claim)
  if (typeof signature !== 'string') throw new Error('sign() must return a base64 signature')
  const token = PROOF_TAG + encJson(claim) + '.' + signature
  return { claim, token, urls: proofUrls(service, handle), line: token }
}

/**
 * Extrae { claim, sig } de un texto público (la página bajada). Devuelve null si no hay prueba.
 * @param {unknown} text
 * @returns {{ claim: ProofClaim, sig: string } | null}
 */
export function parseProof (text) {
  if (typeof text !== 'string') return null
  const m = text.match(/dotrino-verify:([A-Za-z0-9\-_]+)\.([A-Za-z0-9+/=]+)/)
  if (!m) return null
  try { return { claim: decJson(m[1]), sig: m[2] } } catch { return null }
}

/**
 * Valida la prueba bajada (`text`) contra la identidad y el handle reclamados. NO baja la URL
 * (eso lo hace el verificador/Worker con `proofUrls`); acá solo se valida el contenido + la firma.
 * @param {{ text: unknown, pubkey: string, service: string, handle: string }} args
 * @returns {Promise<{ ok:boolean, reason?:string, claim?:ProofClaim }>}
 */
export async function verifyProof ({ text, pubkey, service, handle }) {
  const p = parseProof(text)
  if (!p) return { ok: false, reason: 'proof-not-found' }
  const { claim, sig } = p
  if (claim.svc !== service) return { ok: false, reason: 'wrong-service' }
  if (normHandle(service, claim.handle) !== normHandle(service, handle)) return { ok: false, reason: 'handle-mismatch' }
  if (claim.sub !== await pubkeyId(pubkey)) return { ok: false, reason: 'wrong-identity' }
  const ok = await verifyDeviceSig({ publickey: pubkey, data: claim, signature: sig })
  if (!ok) return { ok: false, reason: 'bad-proof-signature' }
  return { ok: true, claim }
}

/**
 * El VERIFICADOR firma la atestación `op:'verify'`. `verifierKey` = privateJwk del verificador;
 * `verifierPubkey` = su JWK público (= `iss`). `sub` = JWK público del usuario verificado.
 * `reveal:true` (opt-in) adjunta el handle público; por defecto NO se expone nada.
 * El objeto resultante entra tal cual en `@dotrino/reputation` (mismo formato de firma).
 * @param {object} args
 * @param {JsonWebKey} args.verifierKey
 * @param {string} args.verifierPubkey
 * @param {string} args.sub
 * @param {string} args.service
 * @param {string} [args.handle]
 * @param {boolean} [args.reveal]
 * @param {number | null} [args.ttlMs]
 * @param {string | null} [args.proofUrl]
 * @param {string | null} [args.aud]
 * @param {string} [args.claim]
 * @param {object | null} [args.claims]
 * @returns {Promise<Verification & { sig: string }>}
 */
export async function signVerification ({ verifierKey, verifierPubkey, sub, service, handle, reveal = false, ttlMs = null, proofUrl = null, aud = null, claim = 'controls', claims = null }) {
  if (!isSupportedService(service)) throw new Error('unsupported service: ' + service)
  /** @type {Verification} */
  const att = { op: 'verify', iss: verifierPubkey, sub, ch: service, claim, ts: Date.now() }
  // PARA QUIÉN vale. Sin destinatario, una atestación firmada para el chat de la empresa
  // sirve igual ante cualquier otra aplicación que la acepte — el mismo agujero que se
  // cerró en el resto del ecosistema (§destinatario).
  if (aud) att.aud = String(aud).trim()
  if (ttlMs) att.exp = att.ts + ttlMs
  if (reveal) { att.reveal = { handle: normHandle(service, handle) }; if (proofUrl) att.reveal.proofUrl = proofUrl }
  /**
   * `claims` es el CONTENIDO de la atestación, y no es lo mismo que `reveal`.
   *
   * `reveal` es un opt-in del usuario para enseñar un handle que si no quedaría oculto —el
   * badge prueba sin revelar—. Aquí es al revés: los grupos SON lo que la aplicación
   * necesita para decidir a qué sala entras; sin ellos la atestación no sirve de nada.
   */
  if (claims && typeof claims === 'object') att.claims = claims
  const { signature } = await signWithDevice({ privateJwk: verifierKey, data: att })
  return { ...att, sig: signature }
}

/**
 * Valida que una atestación `op:'verify'` está bien firmada por su `iss` (el verificador). El
 * PESO/confianza NO se decide aquí: lo da `aggregateTrust(iss)` (la reputación del verificador).
 * @param {any} att   lo que llegó de fuera, sin comprobar: por eso se mira su forma antes que nada
 * @param {{ audience?: string | null, now?: number }} [opts]
 * @returns {Promise<{ ok:boolean, reason?:string }>}
 */
export async function verifyVerification (att, { audience = null, now = Date.now() } = {}) {
  if (!att || att.op !== 'verify' || typeof att.iss !== 'string' || typeof att.sub !== 'string' || typeof att.sig !== 'string') {
    return { ok: false, reason: 'bad-shape' }
  }
  // Si la atestación DICE para quién es, quien la recibe tiene que ser ese. Y si él dice
  // quién es y la atestación no lo dice, tampoco vale: aceptar una sin destinatario cuando
  // se esperaba uno es justo el agujero que el destinatario viene a cerrar.
  if (audience != null) {
    if (typeof att.aud !== 'string' || !att.aud) return { ok: false, reason: 'no-audience' }
    if (att.aud !== String(audience).trim()) return { ok: false, reason: 'wrong-audience' }
  }
  if (att.exp && now > att.exp) return { ok: false, reason: 'expired' }
  const { sig, ...body } = att
  const ok = await verifyDeviceSig({ publickey: att.iss, data: body, signature: sig })
  return ok ? { ok: true } : { ok: false, reason: 'bad-verifier-signature' }
}

// ----- código de reto (verificar por un canal donde el usuario escribe) -----

// Sin 0/O, 1/I/L ni U: se dicta y se escribe en un chat sin confundirse.
const CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ'
const CODE_RE = /\bDT-([23456789ABCDEFGHJKMNPQRSTVWXYZ]{6})\b/i

/**
 * Un código de un solo uso para verificar por un canal donde el usuario escribe (el chat de
 * un directo). Lo genera el verificador, se lo da al usuario por un canal propio (sellado) y
 * espera verlo en el otro. 30^6 ≈ 729 millones de combinaciones.
 * @returns {string}  p. ej. `DT-7K2QXM`
 */
export function makeChallengeCode () {
  let out = ''
  while (out.length < 6) {
    // 240 = 8 × 30: lo que pasa de ahí se descarta para que ninguna letra salga más que otra.
    for (const b of crypto.getRandomValues(new Uint8Array(8))) {
      if (b < 240 && out.length < 6) out += CODE_ALPHABET[b % CODE_ALPHABET.length]
    }
  }
  return 'DT-' + out
}

/**
 * Busca un código de reto en un texto (un comentario). Devuelve el código en mayúsculas o `null`.
 * @param {unknown} text
 * @returns {string | null}
 */
export function findChallengeCode (text) {
  if (typeof text !== 'string') return null
  const m = text.match(CODE_RE)
  return m ? 'DT-' + m[1].toUpperCase() : null
}

// ----- prueba de dominio por DNS (registro TXT) -----

/**
 * ¿EL DOMINIO PUBLICA ESTE REGISTRO TXT? La prueba de que un dominio es de alguien sin bajar
 * nada de su web: quien controla el DNS del dominio es quien puede escribir ahí. La usa el
 * directorio de nombres (`dotrino-names`) para que `empresa.com` solo lo tenga su dueño.
 *
 * Mira el DNS PÚBLICO, así que no revela nada que no esté ya a la vista de cualquiera. Lo que
 * se publica lo decide quien llama (`expected`, p. ej. `dotrino-names=<huella de la cuenta>`):
 * aquí solo se compara, entero y sin espacios de más.
 *
 * `resolveTxt` se inyecta para las pruebas; por defecto es el de `node:dns/promises`. Los
 * errores del DNS se dicen con su código y no se confunden con «no está»: un dominio que no
 * existe o que no responde no prueba nada, pero tampoco es lo mismo que un TXT que falta.
 *
 * @param {{ domain?: string, expected?: string, resolveTxt?: ((domain: string) => Promise<string[][]>) | null }} [args]
 * @returns {Promise<{ ok:boolean, reason?:string }>}  `reason`: `no-record` | `dns-error:<código>`
 */
export async function verifyDnsTxt ({ domain, expected, resolveTxt = null } = {}) {
  if (typeof domain !== 'string' || !/^[a-z0-9.-]+$/.test(domain)) throw new Error('verifyDnsTxt: invalid domain')
  if (typeof expected !== 'string' || !expected) throw new Error('verifyDnsTxt: expected is required')
  const resolve = resolveTxt || (await import('node:dns/promises')).resolveTxt
  let records
  try {
    records = await resolve(domain)
  } catch (e) {
    return { ok: false, reason: 'dns-error:' + (/** @type {{ code?: string }} */ (e)?.code || 'unknown') }
  }
  // Un TXT puede venir partido en trozos de 255 bytes: se unen antes de comparar.
  const found = (records || []).some((chunks) => (Array.isArray(chunks) ? chunks.join('') : String(chunks)).trim() === expected)
  return found ? { ok: true } : { ok: false, reason: 'no-record' }
}
