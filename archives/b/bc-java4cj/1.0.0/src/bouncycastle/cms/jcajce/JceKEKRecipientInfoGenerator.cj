// JceKEKRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JceKEKRecipientInfoGenerator
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::cms::KEKIdentifier
use bouncycastle::cms::KEKRecipientInfoGenerator
use bouncycastle::operator::jcajce::JceSymmetricKeyWrapper
use javax::crypto::SecretKey
use std::security

class JceKEKRecipientInfoGenerator {

    public func setProvider(provider: Provider): JceKEKRecipientInfoGenerator {
    ((JceSymmetricKeyWrapper)this.wrapper).setProvider(provider)
    return this
    }

    public func setSecureRandom(random: SecureRandom): JceKEKRecipientInfoGenerator {
    ((JceSymmetricKeyWrapper)this.wrapper).setSecureRandom(random)
    return this
    }

}