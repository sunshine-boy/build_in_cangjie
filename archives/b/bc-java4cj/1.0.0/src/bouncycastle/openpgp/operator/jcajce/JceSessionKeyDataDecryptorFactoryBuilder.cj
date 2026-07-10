// JceSessionKeyDataDecryptorFactoryBuilder.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JceSessionKeyDataDecryptorFactoryBuilder
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::bcpg::AEADEncDataPacket
use bouncycastle::bcpg::SymmetricEncIntegrityPacket
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::operator::PGPDataDecryptor
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory
use std::security

class JceSessionKeyDataDecryptorFactoryBuilder {

    public func setProvider(provider: Provider): JceSessionKeyDataDecryptorFactoryBuilder {
    this.helper = new OperatorHelper(new ProviderJcaJceHelper(provider))
    keyConverter.setProvider(provider)
    return this
    }

    public func build(sessionKey: PGPSessionKey): SessionKeyDataDecryptorFactory {
    return JceSessionKeyDataDecryptorFactory(helper, sessionKey)
    }

    public func getSessionKey(): PGPSessionKey {
    return sessionKey
    }

    public func createDataDecryptor(withIntegrityPacket: Bool, encAlgorithm: Int64, key: Array<Int8>): PGPDataDecryptor {
    return helper.createDataDecryptor(withIntegrityPacket, encAlgorithm, key)
    }

}