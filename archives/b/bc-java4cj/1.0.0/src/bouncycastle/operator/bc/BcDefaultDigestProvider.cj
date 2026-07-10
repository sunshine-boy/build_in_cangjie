// BcDefaultDigestProvider.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcDefaultDigestProvider
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::misc::MiscObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::GOST3411Digest
use bouncycastle::crypto::digests::GOST3411_2012_256Digest
use bouncycastle::crypto::digests::GOST3411_2012_512Digest
use bouncycastle::crypto::digests::MD2Digest
use bouncycastle::crypto::digests::MD4Digest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::RIPEMD128Digest
use bouncycastle::crypto::digests::RIPEMD160Digest
use bouncycastle::crypto::digests::RIPEMD256Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::digests::SM3Digest
use bouncycastle::operator::OperatorCreationException
use std::collection

class BcDefaultDigestProvider {

    static public func createTable(): HashMap {
    let table: HashMap = HashMap()
    table.put(OIWObjectIdentifiers.idSHA1, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA1Digest();
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha224, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA224Digest();
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA256Digest();
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha384, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA384Digest();
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha512, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA512Digest();
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha3_224, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA3Digest(224);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha3_256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA3Digest(256);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha3_384, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA3Digest(384);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_sha3_512, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHA3Digest(512);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_shake128, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHAKEDigest(128);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_shake256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SHAKEDigest(256);
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_shake128_len, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new AdjustedXof(new SHAKEDigest(128), ASN1Integer.getInstance(digestAlgorithmIdentifier.getParameters()).intValueExact());
            }
        }
    )
    table.put(NISTObjectIdentifiers.id_shake256_len, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new AdjustedXof(new SHAKEDigest(256), ASN1Integer.getInstance(digestAlgorithmIdentifier.getParameters()).intValueExact());
            }
        }
    )
    table.put(PKCSObjectIdentifiers.md5, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new MD5Digest();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.md4, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new MD4Digest();
            }
        }
    )
    table.put(PKCSObjectIdentifiers.md2, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new MD2Digest();
            }
        }
    )
    table.put(CryptoProObjectIdentifiers.gostR3411, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new GOST3411Digest();
            }
        }
    )
    table.put(RosstandartObjectIdentifiers.id_tc26_gost_3411_12_256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new GOST3411_2012_256Digest();
            }
        }
    )
    table.put(RosstandartObjectIdentifiers.id_tc26_gost_3411_12_512, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new GOST3411_2012_512Digest();
            }
        }
    )
    table.put(TeleTrusTObjectIdentifiers.ripemd128, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new RIPEMD128Digest();
            }
        }
    )
    table.put(TeleTrusTObjectIdentifiers.ripemd160, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new RIPEMD160Digest();
            }
        }
    )
    table.put(TeleTrusTObjectIdentifiers.ripemd256, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new RIPEMD256Digest();
            }
        }
    )
    table.put(GMObjectIdentifiers.sm3, new BcDigestProvider()        {
            public ExtendedDigest get(AlgorithmIdentifier digestAlgorithmIdentifier)
            {
                return new SM3Digest();
            }
        }
    )
    return Collections.unmodifiableMap(table)
    }

    public func get(digestAlgorithmIdentifier: AlgorithmIdentifier): ExtendedDigest {
    return SHA1Digest()
    }

    public func getAlgorithmName(): String {
    return xof.getAlgorithmName() + "-" + length
    }

    public func getDigestSize(): Int64 {
    return (length + 7) / 8
    }

    public func update(in: Int8) {
    xof.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    return doFinal(out, outOff, getDigestSize())
    }

    public func reset() {
    xof.reset()
    }

    public func getByteLength(): Int64 {
    return xof.getByteLength()
    }

    public func doOutput(out: Array<Int8>, outOff: Int64, outLen: Int64): Int64 {
    return xof.doOutput(out, outOff, outLen)
    }

}