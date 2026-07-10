// SQIsignEncodeLvl3.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignEncodeLvl3
// 模块: bouncycastle::pqc::crypto::sqisign

class SQIsignEncodeLvl3 {

    public func fromHint(basis: EcBasis, curve: EcCurve, torsionEvenPower: Int64, hint: Int64): Int64 {
    return EcBasisLvl3.fromHint(basis, curve, torsionEvenPower, hint)
    }

    static public func publicKeyToBytes(pk: SQIsignPublicKeyData): Array<Int8> {
    return SQIsignEncode.publicKeyToBytes(PARAMS, pk)
    }

    static public func publicKeyFromBytes(enc: Array<Int8>): SQIsignPublicKeyData {
    return SQIsignEncode.publicKeyFromBytes(PARAMS, enc, 0)
    }

    static public func secretKeyToBytes(sk: SQIsignSecretKeyData, pk: SQIsignPublicKeyData, algebra: QuatAlg): Array<Int8> {
    return SQIsignEncode.secretKeyToBytes(PARAMS, sk, pk, algebra)
    }

    static public func secretKeyFromBytesFull(enc: Array<Int8>, off: Int64, pkOut: SQIsignPublicKeyData): SQIsignSecretKeyData {
    return SQIsignEncode.secretKeyFromBytesFull(PARAMS, enc, off, pkOut)
    }

    static public func signatureToBytes(sig: SQIsignSignatureLvl3): Array<Int8> {
    return SQIsignEncode.signatureToBytes(PARAMS, sig)
    }

    static public func signatureFromBytes(enc: Array<Int8>): SQIsignSignatureLvl3 {
    let sig: SQIsignSignatureLvl3 = SQIsignSignatureLvl3()
    SQIsignEncode.signatureFromBytes(PARAMS, sig, enc, 0)
    return sig
    }

}