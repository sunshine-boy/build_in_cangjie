// BIKEKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.bike.BIKEKeyPairGenerator
// 模块: bouncycastle::pqc::legacy::bike

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class BIKEKeyPairGenerator {

    public func init(params: KeyGenerationParameters) {
    this.bikeKeyGenerationParameters = (BIKEKeyGenerationParameters)params
    this.random = params.getRandom()
    // get parameters
    arameters        this.r = this.bikeKeyGenerationParameters.getParameters().getR()
    //        this.w = this.bikeKeyGenerationParameters.getParameters().getW();
    this.l = this.bikeKeyGenerationParameters.getParameters().getL()
    //        this.t = this.bikeKeyGenerationParameters.getParameters().getT();
    //        this.nbIter = this.bikeKeyGenerationParameters.getParameters().getNbIter();
    //        this.tau = this.bikeKeyGenerationParameters.getParameters().getTau();
    //        this.hw = w / 2;
    this.L_BYTE = l / 8
    this.R_BYTE = (r + 7) / 8
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: BIKEEngine = bikeKeyGenerationParameters.getParameters().getEngine()
    let h0: Array<Int8> = Array<Int8>(R_BYTE)
    let h1: Array<Int8> = Array<Int8>(R_BYTE)
    let h: Array<Int8> = Array<Int8>(R_BYTE)
    let sigma: Array<Int8> = Array<Int8>(L_BYTE)
    engine.genKeyPair(h0, h1, sigma, h, random)
    // form keys
    form keys        BIKEPublicKeyParameters publicKey = new BIKEPublicKeyParameters(bikeKeyGenerationParameters.getParameters(), h)
    let privateKey: BIKEPrivateKeyParameters = new BIKEPrivateKeyParameters(bikeKeyGenerationParameters.getParameters(), h0, h1, sigma)
    return AsymmetricCipherKeyPair(publicKey, privateKey)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

}