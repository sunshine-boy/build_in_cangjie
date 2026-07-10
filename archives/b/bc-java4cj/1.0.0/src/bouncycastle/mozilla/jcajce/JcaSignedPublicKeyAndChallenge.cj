// JcaSignedPublicKeyAndChallenge.cj — 自动翻译
// 源: org.bouncycastle.mozilla.jcajce.JcaSignedPublicKeyAndChallenge
// 模块: bouncycastle::mozilla::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::mozilla::SignedPublicKeyAndChallenge
use std::security

class JcaSignedPublicKeyAndChallenge {

    public func setProvider(providerName: String): JcaSignedPublicKeyAndChallenge {
    return new JcaSignedPublicKeyAndChallenge(this.spkacSeq, new NamedJcaJceHelper(providerName))
    }

    public func getPublicKey(): PublicKey {
    try        {
            SubjectPublicKeyInfo subjectPublicKeyInfo = spkacSeq.getPublicKeyAndChallenge().getSubjectPublicKeyInfo();
            X509EncodedKeySpec xspec = new X509EncodedKeySpec(subjectPublicKeyInfo.getEncoded());
            

            AlgorithmIdentifier keyAlg = subjectPublicKeyInfo.getAlgorithm();

            KeyFactory factory = helper.createKeyFactory(keyAlg.getAlgorithm().getId());

            return factory.generatePublic(xspec);
        }
    catch (Exception e)        {
            throw new InvalidKeyException("error encoding public key");
        }
    }

}