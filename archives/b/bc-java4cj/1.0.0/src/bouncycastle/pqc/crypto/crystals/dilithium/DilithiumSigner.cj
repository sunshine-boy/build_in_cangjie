// DilithiumSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumSigner
// 模块: bouncycastle::pqc::crypto::crystals::dilithium

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class DilithiumSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            if (param instanceof ParametersWithRandom)
            {
                privKey = (DilithiumPrivateKeyParameters)((ParametersWithRandom)param).getParameters();
                random = ((ParametersWithRandom)param).getRandom();
            }
            else
            {
                privKey = (DilithiumPrivateKeyParameters) {
        param;
                random = null;
            }
    }
    else        {
            pubKey = (DilithiumPublicKeyParameters)param;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let engine: DilithiumEngine = privKey.getParameters().getEngine(random)
    return engine.sign(message, message.size, privKey.rho, privKey.k, privKey.tr, privKey.t0, privKey.s1, privKey.s2)
    }

    public func internalGenerateSignature(message: Array<Int8>, random: Array<Int8>): Array<Int8> {
    let engine: DilithiumEngine = privKey.getParameters().getEngine(this.random)
    return engine.signSignatureInternal(message, message.size, privKey.rho, privKey.k, privKey.tr, privKey.t0, privKey.s1, privKey.s2, random)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let engine: DilithiumEngine = pubKey.getParameters().getEngine(random)
    return engine.signOpen(message, signature, signature.size, pubKey.rho, pubKey.t1)
    }

}