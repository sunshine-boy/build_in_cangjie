// DilithiumKeyPairGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumKeyPairGenerator
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::AsymmetricCipherKeyPairGenerator
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class DilithiumKeyPairGenerator {

    public func initialize(param: KeyGenerationParameters) {
    this.dilithiumParams = ((DilithiumKeyGenerationParameters)param).getParameters()
    this.random = param.getRandom()
    }

    public func genKeyPair(): AsymmetricCipherKeyPair {
    let engine: DilithiumEngine = dilithiumParams.getEngine(random)
    byte[][] keyPair = engine.generateKeyPair()
    // System.out.println("pk gen = ");
    en = ");
        // Helper.printByteArray(keyPair[0]);

        DilithiumPublicKeyParameters pubKey = new DilithiumPublicKeyParameters(dilithiumParams, keyPair[0], keyPair[6]);
        DilithiumPrivateKeyParameters privKey = new DilithiumPrivateKeyParameters(dilithiumParams, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6]);

        return new AsymmetricCipherKeyPair(pubKey, privKey)
    }

    public func init(param: KeyGenerationParameters) {
    this.initialize(param)
    }

    public func generateKeyPair(): AsymmetricCipherKeyPair {
    return genKeyPair()
    }

    public func internalGenerateKeyPair(seed: Array<Int8>): AsymmetricCipherKeyPair {
    let engine: DilithiumEngine = dilithiumParams.getEngine(random)
    byte[][] keyPair = engine.generateKeyPairInternal(seed)
    // System.out.println("pk gen = ");
    en = ");
        // Helper.printByteArray(keyPair[0]);

        DilithiumPublicKeyParameters pubKey = new DilithiumPublicKeyParameters(dilithiumParams, keyPair[0], keyPair[6]);
        DilithiumPrivateKeyParameters privKey = new DilithiumPrivateKeyParameters(dilithiumParams, keyPair[0], keyPair[1], keyPair[2], keyPair[3], keyPair[4], keyPair[5], keyPair[6]);

        return new AsymmetricCipherKeyPair(pubKey, privKey)
    }

}