// AIMerSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.aimer.AIMerSigner
// 模块: bouncycastle::pqc::crypto::aimer

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class provides {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (AIMerPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (AIMerPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (AIMerPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let sig: Array<Int8> = Array<Int8>(params.getSignatureBytes() + message.size)
    let engine: AIMerEngine = AIMerEngine(params)
    let result: Int64 = engine.crypto_sign_signature(sig, message, message.size, privKey.getEncoded(), params, random)
    if (result == 0) {
        return sig
    }
    return Array<Int8>(0)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let sig: Array<Int8> = Array<Int8>(params.getSignatureBytes())
    let engine: AIMerEngine = AIMerEngine(params)
    Array::copyOf(signature,  params.getSignatureBytes())
    return engine.crypto_sign_verify(sig, sig.size, message, message.size, pubKey.getEncoded(), params) == 0
    }

}