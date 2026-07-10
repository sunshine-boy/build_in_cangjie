// CMCEKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.cmce.CMCEKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::cmce

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class CMCEKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.cmceParams = (CMCEKeyGenerationParameters) param
    this.random = param.getRandom()
    //        this.m = this.cmceParams.getParameters().getM();
    //        this.n = this.cmceParams.getParameters().getN();
    //        this.t = this.cmceParams.getParameters().getT();
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: CMCEEngine = cmceParams.getParameters().getEngine()
    let sk: Array<Int8> = Array<Int8>(engine.getPrivateKeySize())
    let pk: Array<Int8> = Array<Int8>(engine.getPublicKeySize())
    engine.kem_keypair(pk, sk, random)
    let pubKey: CMCEPublicKeyParameters = new CMCEPublicKeyParameters(cmceParams.getParameters(), pk)
    let privKey: CMCEPrivateKeyParameters = new CMCEPrivateKeyParameters(cmceParams.getParameters(), sk)
    return AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}