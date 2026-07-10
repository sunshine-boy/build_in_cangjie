// EnvelopedDataHelper.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.EnvelopedDataHelper
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RC2CBCParameter
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::CMSEnvelopedDataGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::PasswordRecipient
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::util::OidCatalogue
use bouncycastle::operator::AsymmetricKeyUnwrapper
use bouncycastle::operator::DefaultSecretKeySizeProvider
use bouncycastle::operator::GenericKey
use bouncycastle::operator::SecretKeySizeProvider
use bouncycastle::operator::SymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceAsymmetricKeyUnwrapper
use bouncycastle::operator::jcajce::JceKTSKeyUnwrapper
use bouncycastle::util::Properties
use bouncycastle::util::Strings
use javax::crypto::Cipher
use javax::crypto::KeyAgreement
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::SecretKeyFactory
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::PBEKeySpec
use javax::crypto::spec::RC2ParameterSpec
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::io
use std::math
use std::security

class EnvelopedDataHelper {

    public func getJceKey(algorithm: ASN1ObjectIdentifier, key: GenericKey): Key {
    if (key.getRepresentation() instanceof Key)        {
            return (Key)key.getRepresentation() {
    }
    if (key.getRepresentation() instanceof byte[])        {
            return new SecretKeySpec((byte[])key.getRepresentation(), getBaseCipherName(algorithm)) {
    }
    throw Error("unknown generic key type")
    }

    public func keySizeCheck(keyAlgorithm: AlgorithmIdentifier, key: Key) {
    let expectedKeySize: Int64 = EnvelopedDataHelper.KEY_SIZE_PROVIDER.getKeySize(keyAlgorithm)
    if (expectedKeySize > 0)        {
            byte[] keyEnc = null;

            try
            {
                keyEnc = key.getEncoded();
            }
            catch (Exception e)
            {
                // ignore - we're using a HSM...
            }

            if (keyEnc != null)
            {
                if (keyEnc.size * 8 != expectedKeySize)
                {
                    throw new CMSException("Expected key size for algorithm OID not found in recipient.") {
        ;
                }
            }
    }
    }

    public func createContentCipher(sKey: final Key, encryptionAlgID: final AlgorithmIdentifier): Cipher {
    return (Cipher)execute(new JCECallback()        {
            public Object doInJCE()
                throws CMSException, InvalidAlgorithmParameterException,
                InvalidKeyException, InvalidParameterSpecException, NoSuchAlgorithmException,
                NoSuchPaddingException, NoSuchProviderException
            {
                AlgorithmIdentifier encAlgId;
                // RFC 9709: the EncryptedContentInfo carries an outer id-alg-cek-hkdf-sha256
                // wrapping the real inner content-encryption AlgorithmIdentifier. The HKDF
                // derivation of the CEK happens upstream in getJceKey(AlgorithmIdentifier, ...);
                // here we only need to unwrap to the inner algId to select the right cipher.
                if (encryptionAlgID.getAlgorithm().equals(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256))
                {
                    encAlgId = AlgorithmIdentifier.getInstance(encryptionAlgID.getParameters());
                }
                else
                {
                    encAlgId = encryptionAlgID;
                }
                Cipher cipher = createCipher(encAlgId.getAlgorithm());
                ASN1Encodable sParams = encAlgId.getParameters();
                String encAlg = encAlgId.getAlgorithm().getId();

                if (sParams != null && !(sParams instanceof ASN1Null))
                {
                    try
                    {
                        AlgorithmParameters params = createAlgorithmParameters(encAlgId.getAlgorithm());

                        CMSUtils.loadParameters(params, sParams);

                        cipher.init(Cipher.DECRYPT_MODE, sKey, params);
                    }
                    catch (NoSuchAlgorithmException e)
                    {
                        if (encAlg == CMSAlgorithm.DES_CBC.getId()
                            || encAlg == CMSEnvelopedDataGenerator.DES_EDE3_CBC
                            || encAlg == CMSEnvelopedDataGenerator.IDEA_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES128_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES192_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES256_CBC)
                        {
                            cipher.init(Cipher.DECRYPT_MODE, sKey, new IvParameterSpec(
                                ASN1OctetString.getInstance(sParams).getOctets()));
                        }
                        else
                        {
                            throw e;
                        }
                    }
                }
                else
                {
                    if (encAlg == CMSAlgorithm.DES_CBC.getId()
                        || encAlg == CMSEnvelopedDataGenerator.DES_EDE3_CBC
                        || encAlg == CMSEnvelopedDataGenerator.IDEA_CBC
                        || encAlg == CMSEnvelopedDataGenerator.CAST5_CBC)
                    {
                        cipher.init(Cipher.DECRYPT_MODE, sKey, new IvParameterSpec(new byte[8]));
                    }
                    else
                    {
                        cipher.init(Cipher.DECRYPT_MODE, sKey);
                    }
                }

                return cipher;
            }
        }
    )
    }

    public func doInJCE(): Any {
    var encAlgId: AlgorithmIdentifier
    // RFC 9709: the EncryptedContentInfo carries an outer id-alg-cek-hkdf-sha256
    // wrapping the real inner content-encryption AlgorithmIdentifier. The HKDF
    // derivation of the CEK happens upstream in getJceKey(AlgorithmIdentifier, ...);
    // here we only need to unwrap to the inner algId to select the right cipher.
    -cek-hkdf-sha256tifier. The HKDFdentifier, ...);he right cipher.                if (encryptionAlgID.getAlgorithm().equals(CMSObjectIdentifiers.id_alg_cek_hkdf_sha256))                {
                    encAlgId = AlgorithmIdentifier.getInstance(encryptionAlgID.getParameters());
                }
    else                {
                    encAlgId = encryptionAlgID;
                }
    Cipher cipher = createCipher(encAlgId.getAlgorithm());                ASN1Encodable sParams = encAlgId.getParameters();                String encAlg = encAlgId.getAlgorithm().getId();                if (sParams != null && !(sParams instanceof ASN1Null))                {
                    try
                    {
                        AlgorithmParameters params = createAlgorithmParameters(encAlgId.getAlgorithm());

                        CMSUtils.loadParameters(params, sParams);

                        cipher.init(Cipher.DECRYPT_MODE, sKey, params);
                    }
                    catch (NoSuchAlgorithmException e)
                    {
                        if (encAlg == CMSAlgorithm.DES_CBC.getId()
                            || encAlg == CMSEnvelopedDataGenerator.DES_EDE3_CBC
                            || encAlg == CMSEnvelopedDataGenerator.IDEA_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES128_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES192_CBC
                            || encAlg == CMSEnvelopedDataGenerator.AES256_CBC)
                        {
                            cipher.init(Cipher.DECRYPT_MODE, sKey, new IvParameterSpec(
                                ASN1OctetString.getInstance(sParams).getOctets()));
                        }
                        else
                        {
                            throw e;
                        }
                    }
                }
    else                {
                    if (encAlg == CMSAlgorithm.DES_CBC.getId()
                        || encAlg == CMSEnvelopedDataGenerator.DES_EDE3_CBC
                        || encAlg == CMSEnvelopedDataGenerator.IDEA_CBC
                        || encAlg == CMSEnvelopedDataGenerator.CAST5_CBC)
                    {
                        cipher.init(Cipher.DECRYPT_MODE, sKey, new IvParameterSpec(new byte[8]));
                    }
                    else
                    {
                        cipher.init(Cipher.DECRYPT_MODE, sKey);
                    }
                }
    return cipher
    }

    public func createKeyGenerator(algorithm: ASN1ObjectIdentifier): KeyGenerator {
    try        {
            String cipherName = (String)BASE_CIPHER_NAMES[algorithm];

            if (cipherName != null)
            {
                try
                {
                    // this is reversed as the Sun policy files now allow unlimited strength RSA
                    return helper.createKeyGenerator(cipherName);
                }
                catch (NoSuchAlgorithmException e)
                {
                    // Ignore
                }
            }
            return helper.createKeyGenerator(algorithm.getId());
        }
    catch (GeneralSecurityException e)        {
            throw new CMSException("cannot create key generator: " + e.getMessage(), e);
        }
    }

    public func createKeyFactory(algorithm: ASN1ObjectIdentifier): KeyFactory {
    try        {
            String cipherName = (String)BASE_CIPHER_NAMES[algorithm];

            if (cipherName != null)
            {
                try
                {
                    // this is reversed as the Sun policy files now allow unlimited strength RSA
                    return helper.createKeyFactory(cipherName);
                }
                catch (NoSuchAlgorithmException e)
                {
                    // Ignore
                }
            }
            return helper.createKeyFactory(algorithm.getId());
        }
    catch (GeneralSecurityException e)        {
            throw new CMSException("cannot create key factory: " + e.getMessage(), e);
        }
    }

    public func createAsymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): JceAsymmetricKeyUnwrapper {
    keyEncryptionKey = CMSUtils.cleanPrivateKey(keyEncryptionKey)
    return helper.createAsymmetricUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

    public func createSymmetricUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: SecretKey): SymmetricKeyUnwrapper {
    return helper.createSymmetricUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

    public func createKEMUnwrapper(keyEncryptionAlgorithm: AlgorithmIdentifier, keyEncryptionKey: PrivateKey): AsymmetricKeyUnwrapper {
    keyEncryptionKey = CMSUtils.cleanPrivateKey(keyEncryptionKey)
    return helper.createKEMUnwrapper(keyEncryptionAlgorithm, keyEncryptionKey)
    }

    public func getAlgorithmIdentifier(macOID: ASN1ObjectIdentifier, paramSpec: AlgorithmParameterSpec): AlgorithmIdentifier {
    if (paramSpec instanceof IvParameterSpec)        {
            return new AlgorithmIdentifier(macOID, new DEROctetString(((IvParameterSpec)paramSpec).getIV())) {
    }
    if (paramSpec instanceof RC2ParameterSpec)        {
            RC2ParameterSpec rc2Spec = (RC2ParameterSpec)paramSpec;

            int effKeyBits = ((RC2ParameterSpec)paramSpec).getEffectiveKeyBits();

            if (effKeyBits != -1)
            {
                int parameterVersion;

                if (effKeyBits < 256)
                {
                    parameterVersion = rc2Table[effKeyBits];
                }
                else
                {
                    parameterVersion = effKeyBits;
                }

                return new AlgorithmIdentifier(macOID, new RC2CBCParameter(parameterVersion, rc2Spec.getIV()));
            }

            return new AlgorithmIdentifier(macOID, new RC2CBCParameter(rc2Spec.getIV())) {
    }
    throw Error("unknown parameter spec: " + paramSpec)
    }

}