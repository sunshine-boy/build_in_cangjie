// HPKE.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.HPKE
// 模块: bouncycastle::crypto::hpke

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class HPKE {

    public func getEncSize(): Int64 {
    return encSize
    }

    public func getAeadId(): Int16 {
    return aeadId
    }

    public func VerifyPSKInputs(mode: Int8, psk: Array<Int8>, pskid: Array<Int8>) {
    let got_psk: Bool = (!Arrays.areEqual(psk, default_psk))
    let got_psk_id: Bool = (!Arrays.areEqual(pskid, default_psk_id))
    if (got_psk != got_psk_id)        {
            throw new IllegalArgumentException("Inconsistent PSK inputs") {
    }
    if (got_psk && (mode % 2 == 0))        {
            throw new IllegalArgumentException("PSK input provided when not needed") {
    }
    if ((!got_psk) && (mode % 2 == 1))        {
            throw new IllegalArgumentException("Missing required PSK input") {
    }
    }

    public func keySchedule(mode: Int8, sharedSecret: Array<Int8>, info: Array<Int8>, psk: Array<Int8>, pskid: Array<Int8>): HPKEContext {
    VerifyPSKInputs(mode, psk, pskid)
    let suiteId: Array<Int8> = Arrays.concatenate(            Strings.toByteArray("HPKE"),            Pack.shortToBigEndian(kemId),            Pack.shortToBigEndian(kdfId),            Pack.shortToBigEndian(aeadId))
    let pskidHash: Array<Int8> = hkdf.LabeledExtract(null, suiteId, "psk_id_hash", pskid)
    let infoHash: Array<Int8> = hkdf.LabeledExtract(null, suiteId, "info_hash", info)
    let modeArray: Array<Int8> = Array<Int8>(1)
    modeArray[0] = mode
    let keyScheduleContext: Array<Int8> = Arrays.concatenate(modeArray, pskidHash, infoHash)
    let secret: Array<Int8> = hkdf.LabeledExtract(sharedSecret, suiteId, "secret", psk)
    let key: Array<Int8> = hkdf.LabeledExpand(secret, suiteId, "key", keyScheduleContext, Nk)
    let base_nonce: Array<Int8> = hkdf.LabeledExpand(secret, suiteId, "base_nonce", keyScheduleContext, 12)
    //Nn
    let exporter_secret: Array<Int8> = hkdf.LabeledExpand(secret, suiteId, "exp", keyScheduleContext, hkdf.getHashSize())
    //todo Nk*2 with replace hash digest size
    return new HPKEContext(new AEAD(aeadId, key, base_nonce), hkdf, exporter_secret, suiteId)
    }

    public func generatePrivateKey(): AsymmetricCipherKeyPair {
    return kem.GeneratePrivateKey()
    }

    public func serializePublicKey(pk: AsymmetricKeyParameter): Array<Int8> {
    return kem.SerializePublicKey(pk)
    }

    public func serializePrivateKey(sk: AsymmetricKeyParameter): Array<Int8> {
    return kem.SerializePrivateKey(sk)
    }

    public func deserializePublicKey(pkEncoded: Array<Int8>): AsymmetricKeyParameter {
    return kem.DeserializePublicKey(pkEncoded)
    }

    public func deserializePrivateKey(skEncoded: Array<Int8>, pkEncoded: Array<Int8>): AsymmetricCipherKeyPair {
    return kem.DeserializePrivateKey(skEncoded, pkEncoded)
    }

    public func deriveKeyPair(ikm: Array<Int8>): AsymmetricCipherKeyPair {
    return kem.DeriveKeyPair(ikm)
    }

    public func receiveExport(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>, exporterContext: Array<Int8>, L: Int64, psk: Array<Int8>, pskId: Array<Int8>, pkS: AsymmetricKeyParameter): Array<Int8> {
    var ctx: HPKEContext
    match (mode)        {
        case mode_base:
            ctx = setupBaseR(enc, skR, info);
            break;
        case mode_auth:
            ctx = setupAuthR(enc, skR, info, pkS);
            break;
        case mode_psk:
            ctx = setupPSKR(enc, skR, info, psk, pskId);
            break;
        case mode_auth_psk:
            ctx = setupAuthPSKR(enc, skR, info, psk, pskId, pkS);
            break;
        default:
            throw new IllegalStateException("Unknown mode") {
    }
    return ctx.export(exporterContext, L)
    }

    public func open(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>, aad: Array<Int8>, ct: Array<Int8>, psk: Array<Int8>, pskId: Array<Int8>, pkS: AsymmetricKeyParameter): Array<Int8> {
    var ctx: HPKEContext
    match (mode)        {
        case mode_base:
            ctx = setupBaseR(enc, skR, info);
            break;
        case mode_auth:
            ctx = setupAuthR(enc, skR, info, pkS);
            break;
        case mode_psk:
            ctx = setupPSKR(enc, skR, info, psk, pskId);
            break;
        case mode_auth_psk:
            ctx = setupAuthPSKR(enc, skR, info, psk, pskId, pkS);
            break;
        default:
            throw new IllegalStateException("Unknown mode") {
    }
    return ctx.open(aad, ct)
    }

    public func setupBaseS(pkR: AsymmetricKeyParameter, info: Array<Int8>): HPKEContextWithEncapsulation {
    byte[][] output = kem.Encap(pkR)
    // sharedSecret, enc
    let ctx: HPKEContext = keySchedule(mode_base, output[0], info, default_psk, default_psk_id)
    return HPKEContextWithEncapsulation(ctx, output[1])
    }

    public func setupBaseR(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>): HPKEContext {
    let sharedSecret: Array<Int8> = kem.Decap(enc, skR)
    return keySchedule(mode_base, sharedSecret, info, default_psk, default_psk_id)
    }

    public func SetupPSKS(pkR: AsymmetricKeyParameter, info: Array<Int8>, psk: Array<Int8>, psk_id: Array<Int8>): HPKEContextWithEncapsulation {
    byte[][] output = kem.Encap(pkR)
    // sharedSecret, enc
    let ctx: HPKEContext = keySchedule(mode_psk, output[0], info, psk, psk_id)
    return HPKEContextWithEncapsulation(ctx, output[1])
    }

    public func setupPSKR(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>, psk: Array<Int8>, psk_id: Array<Int8>): HPKEContext {
    let sharedSecret: Array<Int8> = kem.Decap(enc, skR)
    return keySchedule(mode_psk, sharedSecret, info, psk, psk_id)
    }

    public func setupAuthS(pkR: AsymmetricKeyParameter, info: Array<Int8>, skS: AsymmetricCipherKeyPair): HPKEContextWithEncapsulation {
    byte[][] output = kem.AuthEncap(pkR, skS)
    let ctx: HPKEContext = keySchedule(mode_auth, output[0], info, default_psk, default_psk_id)
    return HPKEContextWithEncapsulation(ctx, output[1])
    }

    public func setupAuthR(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>, pkS: AsymmetricKeyParameter): HPKEContext {
    let sharedSecret: Array<Int8> = kem.AuthDecap(enc, skR, pkS)
    return keySchedule(mode_auth, sharedSecret, info, default_psk, default_psk_id)
    }

    public func setupAuthPSKS(pkR: AsymmetricKeyParameter, info: Array<Int8>, psk: Array<Int8>, psk_id: Array<Int8>, skS: AsymmetricCipherKeyPair): HPKEContextWithEncapsulation {
    byte[][] output = kem.AuthEncap(pkR, skS)
    let ctx: HPKEContext = keySchedule(mode_auth_psk, output[0], info, psk, psk_id)
    return HPKEContextWithEncapsulation(ctx, output[1])
    }

    public func setupAuthPSKR(enc: Array<Int8>, skR: AsymmetricCipherKeyPair, info: Array<Int8>, psk: Array<Int8>, psk_id: Array<Int8>, pkS: AsymmetricKeyParameter): HPKEContext {
    let sharedSecret: Array<Int8> = kem.AuthDecap(enc, skR, pkS)
    return keySchedule(mode_auth_psk, sharedSecret, info, psk, psk_id)
    }

}