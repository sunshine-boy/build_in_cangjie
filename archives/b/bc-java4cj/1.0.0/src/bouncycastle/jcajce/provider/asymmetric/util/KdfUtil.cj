// KdfUtil.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.util.KdfUtil
// 模块: bouncycastle::jcajce::provider::asymmetric::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof
use bouncycastle::crypto::agreement::kdf::ConcatenationKDFGenerator
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::generators::KDF2BytesGenerator
use bouncycastle::crypto::macs::KMAC
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::spec::KEMKDFSpec
use bouncycastle::util::Arrays

class KdfUtil {

    static public func makeKeyBytes(kdfSpec: KEMKDFSpec, secret: Array<Int8>): Array<Int8> {
    var keyBytes: Array<Int8>
    try        {
            if (kdfSpec == null)
            {
                keyBytes = new byte[secret.size];
                Array::copyOf(secret,  keyBytes.size);
            }
            else
            {
                keyBytes = makeKeyBytes(kdfSpec.getKdfAlgorithm(), secret, kdfSpec.getOtherInfo(),
                    kdfSpec.getKeySize());
            }
        }
    finally        {
            Arrays.clear(secret);
        }
    return keyBytes
    }

}