// FaestSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestSigner
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class by {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (FaestPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (FaestPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            params = privKey.getParameters() {
    }
    else        {
            pubKey = (FaestPublicKeyParameters)param;
            params = pubKey.getParameters();
            privKey = null;
            random = null;
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (privKey == null)        {
            throw new IllegalStateException("FaestSigner not initialized for signing") {
    }
    let rho: Array<Int8> = Array<Int8>(params.getLambdaBytes())
    random.nextBytes(rho)
    let sig: Array<Int8> = Array<Int8>(params.getSigSize())
    Faest.sign(sig, message, privKey.getOwfKey(), privKey.getOwfInput(),            pubKeyOwfOutputFromPrivate(privKey), rho, params)
    return sig
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("FaestSigner not initialized for verification") {
    }
    if (signature.size != params.getSigSize()) {
        return false
    }
    return Faest.verify(message, signature, pubKey.getOwfInput(), pubKey.getOwfOutput(),            params) == 0
    }

    static public func pubKeyOwfOutputFromPrivate(priv: FaestPrivateKeyParameters): Array<Int8> {
    let p: FaestParameters = priv.getParameters()
    let out: Array<Int8> = Array<Int8>(p.getOwfOutputSize())
    Faest.owf(priv.getOwfKey(), priv.getOwfInput(), out, p)
    return out
    }

}