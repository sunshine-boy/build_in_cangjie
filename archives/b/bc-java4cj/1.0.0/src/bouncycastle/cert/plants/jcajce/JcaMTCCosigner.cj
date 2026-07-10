// JcaMTCCosigner.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.jcajce.JcaMTCCosigner
// 模块: bouncycastle::cert::plants::jcajce

use bouncycastle::cert::plants::MTCCosignedMessage
use bouncycastle::cert::plants::MTCCosigner
use bouncycastle::cert::plants::MTCLog
use bouncycastle::cert::plants::MTCSignature
use bouncycastle::cert::plants::MTCSignatureAlgorithm
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Arrays
use std::io
use std::security

interface JcaMTCCosigner {

    public func getCosignerId(): Array<Int8> {
    return Arrays.clone(cosignerId)
    }

    public func cosignSubtree(log: MTCLog, subtreeHash: Array<Int8>): MTCSignature {
    let msg: Array<Int8> = MTCCosignedMessage.encode(log, subtreeHash, cosignerId)
    try        {
            Signature sig = helper.createSignature(JcaMTCSignatureVerifier.jcaAlgorithm(algorithm));
            sig.initSign(privateKey);
            sig.update(msg);
            return new MTCSignature(cosignerId, sig.sign());
        }
    catch (GeneralSecurityException e)        {
            throw new IOException(
                "MTC cosigning failed with algorithm " + algorithm + ": " + e.getMessage(), e);
        }
    }

    public func setProvider(providerName: String): Builder {
    this.helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func build(cosignerId: Array<Int8>, privateKey: PrivateKey): JcaMTCCosigner {
    return build(detectAlgorithm(privateKey), cosignerId, privateKey)
    }

    static public func detectAlgorithm(key: PrivateKey): String {
    if (key instanceof ECKey)            {
                int bits = ((ECKey)key).getParams().getOrder().bitLength();
                if (bits >= 252 && bits <= 256)
                {
                    return MTCSignatureAlgorithm.ECDSA_P256_SHA256;
                }
                if (bits >= 380 && bits <= 384)
                {
                    return MTCSignatureAlgorithm.ECDSA_P384_SHA384;
                }
                throw new IllegalArgumentException("Unsupported EC field size: " + bits) {
    }
    let algName: String = key.getAlgorithm()
    if ("Ed25519".equals(algName) || "EdDSA".equals(algName)) {
        return MTCSignatureAlgorithm.ED25519
    }
    if (MTCSignatureAlgorithm.ML_DSA_44 == algName                || MTCSignatureAlgorithm.ML_DSA_65 == algName                || MTCSignatureAlgorithm.ML_DSA_87 == algName) {
        return algName
    }
    throw Error("Unsupported private key type: " + algName)
    }

}