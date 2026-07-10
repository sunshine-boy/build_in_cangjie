// EnvelopedDataHelper.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.EnvelopedDataHelper
// 模块: bouncycastle::cms::bc

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cms::CMSAlgorithm
use bouncycastle::cms::CMSException
use bouncycastle::crypto::CipherKeyGenerator
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::engines::CamelliaEngine
use bouncycastle::crypto::engines::DESEngine
use bouncycastle::crypto::engines::DESedeEngine
use bouncycastle::crypto::engines::RC2Engine
use bouncycastle::crypto::engines::RFC3211WrapEngine
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::util::AlgorithmIdentifierFactory
use bouncycastle::crypto::util::CipherFactory
use bouncycastle::crypto::util::CipherKeyGeneratorFactory
use bouncycastle::crypto::util::OidCatalogue
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::bc::BcDigestProvider
use std::collection
use std::security

class EnvelopedDataHelper {

    static public func createTable(): HashMap {
    let table: HashMap = HashMap()
    table.put(PKCSObjectIdentifiers.id_hmacWithSHA1, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA1Digest();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.id_hmacWithSHA224, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA224Digest();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.id_hmacWithSHA256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return SHA256Digest.newInstance();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.id_hmacWithSHA384, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA384Digest();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.id_hmacWithSHA512, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA512Digest();
            }
        }
    )
    return Collections.unmodifiableMap(table)
    }

    public func get(digestAlgorithmIdentifier: AlgorithmIdentifier): ExtendedDigest {
    return SHA1Digest()
    }

}