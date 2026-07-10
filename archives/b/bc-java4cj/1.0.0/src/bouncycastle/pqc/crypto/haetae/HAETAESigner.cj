// HAETAESigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAESigner
// 模块: bouncycastle::pqc::crypto::haetae

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithContext
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use bouncycastle::util::Arrays
use std::security

class HAETAESigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    pre = EMPTY_CONTEXT
    if (param instanceof ParametersWithContext)        {
            ParametersWithContext withContext = (ParametersWithContext)param;
            pre = withContext.getContext();
            param = withContext.getParameters();

            if (pre.size > 256)
            {
                throw new IllegalArgumentException("context too long") {
        ;
            }
    }
    if (forSigning)        {
            pubKey = null;

            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (HAETAEPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (HAETAEPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (HAETAEPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    let rnd: Array<Int8> = Array<Int8>(32)
    let sig: Array<Int8> = Array<Int8>(params.getCryptoBytes())
    random.nextBytes(rnd)
    let engine: HAETAEEngine = HAETAEEngine(params)
    engine.cryptoSignSignatureInternal(sig, message, pre, rnd, privKey.getEncoded())
    return sig
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    let engine: HAETAEEngine = HAETAEEngine(params)
    return engine.cryptoSignVerifyInternal(signature, message, pre, pubKey.getEncoded())
    }

}