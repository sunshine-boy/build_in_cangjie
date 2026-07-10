// JcaMTCSignatureVerifier.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.jcajce.JcaMTCSignatureVerifier
// 模块: bouncycastle::cert::plants::jcajce

use bouncycastle::cert::plants::MTCSignatureAlgorithm
use bouncycastle::cert::plants::MTCSignatureVerifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::util::Exceptions
use std::security

interface JcaMTCSignatureVerifier {

    public func getAlgorithm(): String {
    return algorithm
    }

    public func verify(cosignedMessage: Array<Int8>, signature: Array<Int8>): Bool {
    try        {
            Signature sig = helper.createSignature(jcaAlgorithm(algorithm));
            sig.initVerify(publicKey);
            sig.update(cosignedMessage);
            return sig.verify(signature);
        }
    catch (GeneralSecurityException e)        {
            throw Exceptions.illegalStateException(
                "unable to verify MTC signature with algorithm " + algorithm + ": " + e.getMessage(), e);
        }
    }

    public func setProvider(providerName: String): Builder {
    this.helper = new NamedJcaJceHelper(providerName)
    return this
    }

    public func build(publicKey: PublicKey): JcaMTCSignatureVerifier {
    return build(detectAlgorithm(publicKey), publicKey)
    }

}