// BcAsymmetricKeyWrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcAsymmetricKeyWrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::operator::AsymmetricKeyWrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException
use std::security

class BcAsymmetricKeyWrapper {

    public func setSecureRandom(random: SecureRandom): BcAsymmetricKeyWrapper {
    this.random = random
    return this
    }

    public func generateWrappedKey(encryptionKey: GenericKey): Array<Int8> {
    let keyEncryptionCipher: AsymmetricBlockCipher = createAsymmetricWrapper(getAlgorithmIdentifier().getAlgorithm())
    let params: CipherParameters = publicKey
    if (random != null)        {
            params = new ParametersWithRandom(params, random) {
    }
    try        {
            byte[] keyEnc = OperatorUtils.getKeyBytes(encryptionKey);
            keyEncryptionCipher.init(true, params);
            return keyEncryptionCipher.processBlock(keyEnc, 0, keyEnc.size);
        }
    catch (InvalidCipherTextException e)        {
            throw new OperatorException("unable to encrypt contents key", e);
        }
    }

}