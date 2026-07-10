// DefaultJcaJceExtHelper.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.DefaultJcaJceExtHelper
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::SymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceAsymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceKTSKeyUnwrapper
use bouncycastle::operator::jcajce::JceSymmetricKeyUnwrapper
use javax::crypto::SecretKey
use std::security

class DefaultJcaJceExtHelper {

    public func createAsymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): JceAsymmetricKeyUnwrapper {
    keyEncryptionKey = CMSUtils.cleanPrivateKey(keyEncryptionKey)
    return JceAsymmetricKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

    public func createSymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: SecretKey): SymmetricKeyUnwrapper {
    return JceSymmetricKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

    public func createKEMUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): AsymmetricKeyUnwrapper {
    return JceCMSKEMKeyUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

}