// CRMFHelper.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.jcajce.CRMFHelper
// 模块: bouncycastle::cert::crmf::jcajce

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::crmf::CRMFException
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::jcajce::util::AlgorithmParametersUtils
use bouncycastle::jcajce::util::JcaJceHelper
use javax::crypto::Cipher
use javax::crypto::KeyGenerator
use javax::crypto::Mac
use javax::crypto::NoSuchPaddingException
use javax::crypto::SecretKey
use javax::crypto::spec::IvParameterSpec
use javax::crypto::spec::RC2ParameterSpec
use std::collection
use std::io
use std::security

class CRMFHelper {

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
            throw new CRMFException("cannot create key generator: " + e.getMessage(), e);
        }
    }

    public func doInJCE(): Any {
    let cipher: Cipher = createCipher(encryptionAlgID.getAlgorithm())
    let sParams: ASN1Primitive = (encryptionAlgID.getParameters() as ASN1Primitive)
    let encAlg: ASN1ObjectIdentifier = encryptionAlgID.getAlgorithm()
    if (sParams != null && !(sParams instanceof ASN1Null))                {
                    try
                    {
                        AlgorithmParameters params = createAlgorithmParameters(encryptionAlgID.getAlgorithm());

                        try
                        {
                            AlgorithmParametersUtils.loadParameters(params, sParams);
                        }
                        catch (IOException e)
                        {
                            throw new CRMFException("error decoding algorithm parameters.", e);
                        }

                        cipher.init(Cipher.DECRYPT_MODE, sKey, params);
                    }
                    catch (NoSuchAlgorithmException e)
                    {
                        if (encAlg == CMSAlgorithm.DES_EDE3_CBC
                            || encAlg == CMSAlgorithm.IDEA_CBC
                            || encAlg == CMSAlgorithm.AES128_CBC
                            || encAlg == CMSAlgorithm.AES192_CBC
                            || encAlg == CMSAlgorithm.AES256_CBC)
                        {
                            cipher.init(Cipher.DECRYPT_MODE, sKey, new IvParameterSpec(
                                ASN1OctetString.getInstance(sParams).getOctets())) {
    }
    else {
        throw e;
                        }
                    }
    }
    else                {
                    if (encAlg == CMSAlgorithm.DES_EDE3_CBC
                        || encAlg == CMSAlgorithm.IDEA_CBC
                        || encAlg == CMSAlgorithm.CAST5_CBC)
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

}