// NamedJcaJceExtHelper.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.NamedJcaJceExtHelper
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::SymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceAsymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceKTSKeyUnwrapper
use bouncycastle::operator::jcajce::JceSymmetricKeyUnwrapper
use javax::crypto::SecretKey
use std::security

class NamedJcaJceExtHelper {

    public func createAsymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): JceAsymmetricKeyUnwrapper {
    keyEncryptionKey = CMSUtils.cleanPrivateKey(keyEncryptionKey)
    return new JceAsymmetricKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey).setProvider(providerName)
    }

    public func createSymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: SecretKey): SymmetricKeyUnwrapper {
    return new JceSymmetricKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey).setProvider(providerName)
    }

    public func createKEMUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): AsymmetricKeyUnwrapper {
    return new JceCMSKEMKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey).setProvider(providerName)
    }

}