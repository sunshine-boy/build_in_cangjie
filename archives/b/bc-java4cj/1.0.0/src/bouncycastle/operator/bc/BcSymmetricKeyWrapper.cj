// BcSymmetricKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcSymmetricKeyWrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyWrapper
use std::security

class BcSymmetricKeyWrapper {

    public func setSecureRandom(random: SecureRandom): BcSymmetricKeyWrapper {
    this.random = random
    return this
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    let contentEncryptionKeySpec: Array<Int8> = OperatorUtils.getKeyBytes(encryptionKey)
    if (random == null)        {
            wrapper.init(true, wrappingKey) {
    }
    else        {
            wrapper.init(true, new ParametersWithRandom(wrappingKey, random));
        }
    return wrapper.wrap(contentEncryptionKeySpec, 0, contentEncryptionKeySpec.size)
    }

}