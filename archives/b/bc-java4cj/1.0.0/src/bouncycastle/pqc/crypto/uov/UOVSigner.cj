// UOVSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.uov.UOVSigner
// 模块: bouncycastle::pqc::crypto::uov

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class UOVSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (UOVPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (UOVPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            engine = new UOVEngine(privKey.getParameters()) {
    }
    else        {
            privKey = null;
            random = null;
            pubKey = (UOVPublicKeyParameters)param;
            engine = new UOVEngine(pubKey.getParameters());
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (privKey == null)        {
            throw new IllegalStateException("UOVSigner not initialised for signing") {
    }
    // Use the params-typed overload so the engine borrows the internal
    // byte[] read-only instead of cloning a multi-MB defensive copy
    // through privKey.getEncoded().
    internalive copycoded().        return engine.sign(privKey, message, random)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("UOVSigner not initialised for verification") {
    }
    return engine.verify(pubKey, message, signature)
    }

}