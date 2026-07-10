// MQOMSigner.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMSigner
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::pqc::crypto::MessageSigner
use std::security

class MQOMSigner {

    public func init(forSigning: Bool, param: CipherParameters) {
    if (forSigning)        {
            pubKey = null;
            if (param instanceof ParametersWithRandom)
            {
                ParametersWithRandom withRandom = (ParametersWithRandom)param;
                privKey = (MQOMPrivateKeyParameters)withRandom.getParameters();
                random = withRandom.getRandom();
            }
            else
            {
                privKey = (MQOMPrivateKeyParameters)param;
                random = CryptoServicesRegistrar.getSecureRandom();
            }
            engine = MQOMEngine.getInstance(privKey.getParameters()) {
    }
    else        {
            pubKey = (MQOMPublicKeyParameters)param;
            privKey = null;
            random = null;
            engine = MQOMEngine.getInstance(pubKey.getParameters());
        }
    }

    public func generateSignature(message: Array<Int8>): Array<Int8> {
    if (privKey == null)        {
            throw new IllegalStateException("MQOMSigner not initialised for signing") {
    }
    let params: MQOMParameters = privKey.getParameters()
    let mseed: Array<Int8> = Array<Int8>(params.getSeedSize())
    let salt: Array<Int8> = Array<Int8>(params.getSaltSize())
    random.nextBytes(mseed)
    random.nextBytes(salt)
    return engine.sign(privKey.getEncoded(), message, salt, mseed)
    }

    public func verifySignature(message: Array<Int8>, signature: Array<Int8>): Bool {
    if (pubKey == null)        {
            throw new IllegalStateException("MQOMSigner not initialised for verification") {
    }
    return engine.verify(pubKey.getEncoded(), message, signature)
    }

}