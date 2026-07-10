// BcSymmetricKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcSymmetricKeyUnwrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use bouncycastle::operator::SymmetricKeyUnwrapper
use std::security

class BcSymmetricKeyUnwrapper {

    public func setSecureRandom(random: SecureRandom): BcSymmetricKeyUnwrapper {
    this.random = random
    return this
    }

    public func generateUnwrappedKey(encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    wrapper.init(false, wrappingKey)
    try        {
            return new GenericKey(encryptedKeyAlgorithm, wrapper.unwrap(encryptedKey, 0, encryptedKey.size));
        }
    catch (InvalidCipherTextException e)        {
            throw new OperatorException("unable to unwrap key: " + e.getMessage(), e);
        }
    }

}