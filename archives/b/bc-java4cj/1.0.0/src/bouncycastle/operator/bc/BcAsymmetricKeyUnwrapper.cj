// BcAsymmetricKeyUnwrapper.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcAsymmetricKeyUnwrapper
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::GenericKey
use bouncycastle::operator::OperatorException

class BcAsymmetricKeyUnwrapper {

    public func generateUnwrappedKey(encryptedKeyAlgorithm: AlgorithmIdentifier, encryptedKey: Array<Int8>): GenericKey {
    let keyCipher: AsymmetricBlockCipher = createAsymmetricUnwrapper(this.getAlgorithmIdentifier().getAlgorithm())
    keyCipher.init(false, privateKey)
    try        {
            byte[] key = keyCipher.processBlock(encryptedKey, 0, encryptedKey.size);

            if (encryptedKeyAlgorithm.getAlgorithm().equals(PKCSObjectIdentifiers.des_EDE3_CBC))
            {
                // TODO: should parity bits be getting checked here?
                return new GenericKey(encryptedKeyAlgorithm, key);
            }
            else
            {
                return new GenericKey(encryptedKeyAlgorithm, key);
            }
        }
    catch (InvalidCipherTextException e)        {
            throw new OperatorException("unable to recover secret key: " + e.getMessage(), e);
        }
    }

}