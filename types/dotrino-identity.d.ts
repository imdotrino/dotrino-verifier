// @dotrino/identity/capabilities no publica tipos: aquí va lo que este paquete usa de él.
declare module '@dotrino/identity/capabilities' {
  /** Firma `canonicalStringify(data)` con una llave de dispositivo; devuelve la firma P1363 en base64. */
  export function signWithDevice (args: {
    privateJwk?: JsonWebKey
    privateKey?: CryptoKey
    publickey?: string
    data: unknown
    sign?: (canonical: string) => Promise<string>
  }): Promise<{ signature: string, publickey: string }>
  /** ¿`signature` (base64) sobre `data` la hizo la privada de `publickey` (JWK en texto)? */
  export function verifyDeviceSig (args: { publickey: string, data: unknown, signature: string }): Promise<boolean>
  /** SHA-256 en hex del JWK canónico. */
  export function pubkeyId (publicJwk: string | JsonWebKey): Promise<string>
}
