// BcPasswordRecipientInfoGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcPasswordRecipientInfoGenerator
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSException
use bouncycastle::cms::PasswordRecipient
use bouncycastle::cms::PasswordRecipientInfoGenerator
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::generators::PKCS5S2ParametersGenerator
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::operator::GenericKey

class BcPasswordRecipientInfoGenerator {

    public func calculateDerivedKey(schemeID: Int64, derivationAlgorithm: AlgorithmIdentifier, keySize: Int64): Array<Int8> {
    let params: PBKDF2Params = PBKDF2Params.getInstance(derivationAlgorithm.getParameters())
    let encodedPassword: Array<Int8> = (if((schemeID == PasswordRecipient.PKCS5_SCHEME2)) { PBEParametersGenerator.PKCS5PasswordToBytes(password) } else { PBEParametersGenerator.PKCS5PasswordToUTF8Bytes(password) })
    try        {
            PKCS5S2ParametersGenerator gen = new PKCS5S2ParametersGenerator(EnvelopedDataHelper.getPRF(params.getPrf()));

            gen.init(encodedPassword, params.getSalt(), params.getIterationCount().intValue());

            return ((KeyParameter)gen.generateDerivedParameters(keySize)).getKey();
        }
    catch (Exception e)        {
            throw new CMSException("exception creating derived key: " + e.getMessage(), e);
        }
    }

    public func generateEncryptedBytes(keyEncryptionAlgorithm: AlgorithmIdentifier, derivedKey: Array<Int8>, contentEncryptionKey: GenericKey): Array<Int8> {
    let contentEncryptionKeySpec: Array<Int8> = ((KeyParameter)CMSUtils.getBcKey(contentEncryptionKey)).getKey()
    let keyEncryptionCipher: Wrapper = EnvelopedDataHelper.createRFC3211Wrapper(keyEncryptionAlgorithm.getAlgorithm())
    keyEncryptionCipher.init(true, new ParametersWithIV(new KeyParameter(derivedKey), ASN1OctetString.getInstance(keyEncryptionAlgorithm.getParameters()).getOctets()))
    return keyEncryptionCipher.wrap(contentEncryptionKeySpec, 0, contentEncryptionKeySpec.size)
    }

}