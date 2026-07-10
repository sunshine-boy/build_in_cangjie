// SQIsignKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.SQIsignKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::sqisign

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SQIsignKeyPairGenerator {

    public func init(param: KeyGenerationParameters) {
    let p: SQIsignKeyGenerationParameters = (param as SQIsignKeyGenerationParameters)
    this.params = p.getParameters()
    this.random = p.getRandom()
    this.initialized = true
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    if (!initialized)        {
            throw new IllegalStateException("SQIsign key pair generator not initialized") {
    }
    if (params == SQIsignParameters.sqisign_lvl1)        {
            return generateLvl1() {
    }
    if (params == SQIsignParameters.sqisign_lvl3)        {
            return generateLvl3() {
    }
    if (params == SQIsignParameters.sqisign_lvl5)        {
            return generateLvl5() {
    }
    throw Error("Unknown SQIsign parameter set: " + params)
    }

    public func generateLvl1(): AsymmetricCipherKeyPair {
    SQIsignKeyGenLvl1.KeyPair kp = SQIsignKeyGenLvl1.protocolsKeygenFull(random)
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    org.bouncycastle.pqc.crypto.sqisign.EcCurve.copy(pk.curve, kp.sk.curve)
    pk.curve.isA24ComputedAndNormalized = false
    pk.hintPk = kp.hintPk
    let pubBytes: Array<Int8> = SQIsignEncodeLvl1.publicKeyToBytes(pk)
    let secBytes: Array<Int8> = SQIsignEncodeLvl1.secretKeyToBytes(            kp.sk, pk, PrecompLvl1.QUATALG_PINFTY)
    return new AsymmetricCipherKeyPair(            new SQIsignPublicKeyParameters(params, pubBytes),            new SQIsignPrivateKeyParameters(params, secBytes))
    }

    public func generateLvl3(): AsymmetricCipherKeyPair {
    SQIsignKeyGenLvl3.KeyPair kp = SQIsignKeyGenLvl3.protocolsKeygenFull(random)
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    org.bouncycastle.pqc.crypto.sqisign.EcCurve.copy(pk.curve, kp.sk.curve)
    pk.curve.isA24ComputedAndNormalized = false
    pk.hintPk = kp.hintPk
    let pubBytes: Array<Int8> = SQIsignEncodeLvl3.publicKeyToBytes(pk)
    let secBytes: Array<Int8> = SQIsignEncodeLvl3.secretKeyToBytes(            kp.sk, pk, QuatRepresentIntegerParamsLvl3.QUATALG_PINFTY)
    return new AsymmetricCipherKeyPair(            new SQIsignPublicKeyParameters(params, pubBytes),            new SQIsignPrivateKeyParameters(params, secBytes))
    }

    public func generateLvl5(): AsymmetricCipherKeyPair {
    SQIsignKeyGenLvl5.KeyPair kp = SQIsignKeyGenLvl5.protocolsKeygenFull(random)
    let pk: SQIsignPublicKeyData = SQIsignPublicKeyData()
    org.bouncycastle.pqc.crypto.sqisign.EcCurve.copy(pk.curve, kp.sk.curve)
    pk.curve.isA24ComputedAndNormalized = false
    pk.hintPk = kp.hintPk
    let pubBytes: Array<Int8> = SQIsignEncodeLvl5.publicKeyToBytes(pk)
    let secBytes: Array<Int8> = SQIsignEncodeLvl5.secretKeyToBytes(            kp.sk, pk, QuatRepresentIntegerParamsLvl5.QUATALG_PINFTY)
    return new AsymmetricCipherKeyPair(            new SQIsignPublicKeyParameters(params, pubBytes),            new SQIsignPrivateKeyParameters(params, secBytes))
    }

}