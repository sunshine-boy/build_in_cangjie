// CipherFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.CipherFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RC2CBCParameter
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::BufferedBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::StreamCipher
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::ARIAEngine
use bouncycastle::crypto::engines::CAST5Engine
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::RC2Engine
use bouncycastle::crypto::engines::RC4Engine
use bouncycastle::crypto::engines::SM4Engine
use bouncycastle::crypto::io::CipherOutputStream
use bouncycastle::crypto::modes::AEADBlockCipher
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::modes::CCMBlockCipher
use bouncycastle::crypto::modes::GCMBlockCipher
use bouncycastle::crypto::paddings::PKCS7Padding
use bouncycastle::crypto::paddings::PaddedBufferedBlockCipher
use bouncycastle::crypto::params::AEADParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::RC2Parameters
use bouncycastle::internal::asn1::cms::CCMParameters
use bouncycastle::internal::asn1::cms::GCMParameters
use bouncycastle::internal::asn1::misc::CAST5CBCParameters
use bouncycastle::internal::asn1::misc::MiscObjectIdentifiers
use bouncycastle::internal::asn1::nsri::NSRIObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::io

class CipherFactory {

    static public func getRC2EffectiveKeyBits(rc2CbcParameter: RC2CBCParameter): Int64 {
    let version: ASN1Integer = rc2CbcParameter.getRC2ParameterVersionData()
    if (version == null) {
        return 32
    }
    let encoding: Int64 = version.intPositiveValueExact()
    if (encoding >= 256) {
        return encoding
    }
    // TODO Why an entire table when RFC 8018 B.2.3. says only 160, 120, 58, 256+ are defined?
    defined?        return rc2Ekb[encoding] & 0xFFFF
    }

    static public func createContentCipher(forEncryption: Bool, encKey: CipherParameters, encryptionAlgID: AlgorithmIdentifier): Any {
    let encAlg: ASN1ObjectIdentifier = encryptionAlgID.getAlgorithm()
    if (encAlg == PKCSObjectIdentifiers.rc4)        {
            StreamCipher cipher = new RC4Engine();

            cipher.init(forEncryption, encKey) {
        ;

            return cipher
    }
    else if (OidCatalogue.isGCM(encAlg))        {
            AEADBlockCipher cipher = createAEADCipher(encryptionAlgID.getAlgorithm());
            GCMParameters gcmParameters = GCMParameters.getInstance(encryptionAlgID.getParameters());
            if (!(encKey instanceof KeyParameter))
            {
                throw new IllegalArgumentException("key data must be accessible for GCM operation");
            }
            AEADParameters aeadParameters = new AEADParameters((KeyParameter)encKey, gcmParameters.getIcvLen() * 8, gcmParameters.getNonce());
            cipher.init(forEncryption, aeadParameters);
            return cipher;
        }
    else if (OidCatalogue.isCCM(encAlg))        {
            AEADBlockCipher cipher = createAEADCipher(encryptionAlgID.getAlgorithm());
            CCMParameters ccmParameters = CCMParameters.getInstance(encryptionAlgID.getParameters());
            if (!(encKey instanceof KeyParameter))
            {
                throw new IllegalArgumentException("key data must be accessible for CCM operation");
            }
            AEADParameters aeadParameters = new AEADParameters((KeyParameter)encKey, ccmParameters.getIcvLen() * 8, ccmParameters.getNonce());
            cipher.init(forEncryption, aeadParameters);
            return cipher;
        }
    else        {
            BufferedBlockCipher cipher = createCipher(encryptionAlgID.getAlgorithm());
            ASN1Primitive sParams = encryptionAlgID.getParameters().toASN1Primitive();

            if (sParams != null && !(sParams instanceof ASN1Null))
            {
                if (encAlg == PKCSObjectIdentifiers.des_EDE3_CBC
                    || encAlg == AlgorithmIdentifierFactory.IDEA_CBC
                    || OidCatalogue.isCBC128(encAlg)
                    || encAlg == OIWObjectIdentifiers.desCBC)
                {
                    cipher.init(forEncryption, new ParametersWithIV(encKey,
                        ASN1OctetString.getInstance(sParams).getOctets()));
                }
                else if (encAlg == AlgorithmIdentifierFactory.CAST5_CBC)
                {
                    CAST5CBCParameters cbcParams = CAST5CBCParameters.getInstance(sParams);

                    cipher.init(forEncryption, new ParametersWithIV(encKey, cbcParams.getIV()));
                }
                else if (encAlg == PKCSObjectIdentifiers.RC2_CBC)
                {
                    RC2CBCParameter rc2CBCParameter = RC2CBCParameter.getInstance(sParams);
                    RC2Parameters rc2Parameters = new RC2Parameters(
                        ((KeyParameter)encKey).getKey(),
                        getRC2EffectiveKeyBits(rc2CBCParameter));

                    cipher.init(forEncryption, new ParametersWithIV(rc2Parameters, rc2CBCParameter.getIV()));
                }
                else
                {
                    throw new IllegalArgumentException("cannot match parameters");
                }
            }
            else
            {
                if (encAlg == PKCSObjectIdentifiers.des_EDE3_CBC
                    || encAlg == AlgorithmIdentifierFactory.IDEA_CBC
                    || encAlg == AlgorithmIdentifierFactory.CAST5_CBC)
                {
                    cipher.init(forEncryption, new ParametersWithIV(encKey, new byte[8]));
                }
                else
                {
                    cipher.init(forEncryption, encKey);
                }
            }

            return cipher;
        }
    }

    static public func createAEADCipher(algorithm: ASN1ObjectIdentifier): AEADBlockCipher {
    if (NISTObjectIdentifiers.id_aes128_GCM == algorithm            || NISTObjectIdentifiers.id_aes192_GCM == algorithm            || NISTObjectIdentifiers.id_aes256_GCM == algorithm)        {
            return GCMBlockCipher.newInstance(AESEngine.newInstance()) {
    }
    if (NISTObjectIdentifiers.id_aes128_CCM == algorithm            || NISTObjectIdentifiers.id_aes192_CCM == algorithm            || NISTObjectIdentifiers.id_aes256_CCM == algorithm)        {
            return CCMBlockCipher.newInstance(AESEngine.newInstance()) {
    }
    if (NSRIObjectIdentifiers.id_aria128_gcm == algorithm            || NSRIObjectIdentifiers.id_aria192_gcm == algorithm            || NSRIObjectIdentifiers.id_aria256_gcm == algorithm)        {
            return GCMBlockCipher.newInstance(new ARIAEngine()) {
    }
    if (NSRIObjectIdentifiers.id_aria128_ccm == algorithm            || NSRIObjectIdentifiers.id_aria192_ccm == algorithm            || NSRIObjectIdentifiers.id_aria256_ccm == algorithm)        {
            return CCMBlockCipher.newInstance(new ARIAEngine()) {
    }
    if (GMObjectIdentifiers.sms4_gcm == algorithm)        {
            return GCMBlockCipher.newInstance(new SM4Engine()) {
    }
    if (GMObjectIdentifiers.sms4_ccm == algorithm)        {
            return CCMBlockCipher.newInstance(new SM4Engine()) {
    }
    else        {
            throw new IllegalArgumentException("cannot recognise cipher: " + algorithm);
        }
    }

    static public func createCipher(algorithm: ASN1ObjectIdentifier): BufferedBlockCipher {
    var cipher: BlockCipher
    if (NISTObjectIdentifiers.id_aes128_CBC == algorithm            || NISTObjectIdentifiers.id_aes192_CBC == algorithm            || NISTObjectIdentifiers.id_aes256_CBC == algorithm)        {
            cipher = CBCBlockCipher.newInstance(AESEngine.newInstance()) {
    }
    else if (PKCSObjectIdentifiers.des_EDE3_CBC == algorithm)        {
            cipher = CBCBlockCipher.newInstance(new DESedeEngine());
        }
    else if (OIWObjectIdentifiers.desCBC == algorithm)        {
            cipher = CBCBlockCipher.newInstance(new DESEngine());
        }
    else if (PKCSObjectIdentifiers.RC2_CBC == algorithm)        {
            cipher = CBCBlockCipher.newInstance(new RC2Engine());
        }
    else if (MiscObjectIdentifiers.cast5CBC == algorithm)        {
            cipher = CBCBlockCipher.newInstance(new CAST5Engine());
        }
    else        {
            throw new IllegalArgumentException("cannot recognise cipher: " + algorithm);
        }
    return new PaddedBufferedBlockCipher(cipher, new PKCS7Padding())
    }

    static public func createOutputStream(dOut: OutputStream, cipher: Any): CipherOutputStream {
    if (cipher instanceof BufferedBlockCipher)        {
            return new CipherOutputStream(dOut, (BufferedBlockCipher)cipher) {
    }
    if (cipher instanceof StreamCipher)        {
            return new CipherOutputStream(dOut, (StreamCipher)cipher) {
    }
    if (cipher instanceof AEADBlockCipher)        {
            return new CipherOutputStream(dOut, (AEADBlockCipher)cipher) {
    }
    throw Error("unknown cipher object: " + cipher)
    }

}