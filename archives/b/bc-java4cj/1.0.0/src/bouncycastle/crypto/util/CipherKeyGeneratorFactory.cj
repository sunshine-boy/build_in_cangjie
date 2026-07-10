// CipherKeyGeneratorFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.CipherKeyGeneratorFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::generators::DESKeyGenerator
use bouncycastle::crypto::generators::DESedeKeyGenerator
use bouncycastle::internal::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::internal::asn1::nsri::NSRIObjectIdentifiers
use bouncycastle::internal::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::internal::asn1::oiw::OIWObjectIdentifiers
use std::security

class CipherKeyGeneratorFactory {

    static public func createKeyGenerator(algorithm: ASN1ObjectIdentifier, random: SecureRandom): CipherKeyGenerator {
    if (NISTObjectIdentifiers.id_aes128_CBC == algorithm)        {
            return createCipherKeyGenerator(random, 128) {
    }
    else if (NISTObjectIdentifiers.id_aes192_CBC == algorithm)        {
            return createCipherKeyGenerator(random, 192);
        }
    else if (NISTObjectIdentifiers.id_aes256_CBC == algorithm)        {
            return createCipherKeyGenerator(random, 256);
        }
    else if (NISTObjectIdentifiers.id_aes128_GCM == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (NISTObjectIdentifiers.id_aes192_GCM == algorithm)        {
            return createCipherKeyGenerator(random, 192);
        }
    else if (NISTObjectIdentifiers.id_aes256_GCM == algorithm)        {
            return createCipherKeyGenerator(random, 256);
        }
    else if (NISTObjectIdentifiers.id_aes128_CCM == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (NISTObjectIdentifiers.id_aes192_CCM == algorithm)        {
            return createCipherKeyGenerator(random, 192);
        }
    else if (NISTObjectIdentifiers.id_aes256_CCM == algorithm)        {
            return createCipherKeyGenerator(random, 256);
        }
    else if (NSRIObjectIdentifiers.id_aria128_gcm == algorithm            || NSRIObjectIdentifiers.id_aria128_ccm == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (NSRIObjectIdentifiers.id_aria192_gcm == algorithm            || NSRIObjectIdentifiers.id_aria192_ccm == algorithm)        {
            return createCipherKeyGenerator(random, 192);
        }
    else if (NSRIObjectIdentifiers.id_aria256_gcm == algorithm            || NSRIObjectIdentifiers.id_aria256_ccm == algorithm)        {
            return createCipherKeyGenerator(random, 256);
        }
    else if (GMObjectIdentifiers.sms4_gcm == algorithm            || GMObjectIdentifiers.sms4_ccm == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (PKCSObjectIdentifiers.des_EDE3_CBC == algorithm)        {
            DESedeKeyGenerator keyGen = new DESedeKeyGenerator();

            keyGen.init(new KeyGenerationParameters(random, 192));

            return keyGen;
        }
    else if (NTTObjectIdentifiers.id_camellia128_cbc == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (NTTObjectIdentifiers.id_camellia192_cbc == algorithm)        {
            return createCipherKeyGenerator(random, 192);
        }
    else if (NTTObjectIdentifiers.id_camellia256_cbc == algorithm)        {
            return createCipherKeyGenerator(random, 256);
        }
    else if (KISAObjectIdentifiers.id_seedCBC == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (AlgorithmIdentifierFactory.CAST5_CBC == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (OIWObjectIdentifiers.desCBC == algorithm)        {
            DESKeyGenerator keyGen = new DESKeyGenerator();

            keyGen.init(new KeyGenerationParameters(random, 64));

            return keyGen;
        }
    else if (PKCSObjectIdentifiers.rc4 == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else if (PKCSObjectIdentifiers.RC2_CBC == algorithm)        {
            return createCipherKeyGenerator(random, 128);
        }
    else        {
            throw new IllegalArgumentException("cannot recognise cipher: " + algorithm);
        }
    }

    static public func createCipherKeyGenerator(random: SecureRandom, keySize: Int64): CipherKeyGenerator {
    let keyGen: CipherKeyGenerator = CipherKeyGenerator()
    keyGen.init(new KeyGenerationParameters(random, keySize))
    return keyGen
    }

}