// DigestFactory.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.DigestFactory
// 模块: bouncycastle::crypto::util

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::MD5Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA224Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHA512tDigest
use bouncycastle::crypto::digests::SHAKEDigest
use std::collection

class for {

    public func createClone(original: Digest): Digest {
    return new MD5Digest((MD5Digest)original)
    }

    static public func createMD5(): Digest {
    return MD5Digest()
    }

    static public func createMD5PRF(): Digest {
    return MD5Digest()
    }

    static public func createSHA1(): Digest {
    return SHA1Digest()
    }

    static public func createSHA1PRF(): Digest {
    return SHA1Digest(CryptoServicePurpose.PRF)
    }

    static public func createSHA224(): Digest {
    return SHA224Digest()
    }

    static public func createSHA224PRF(): Digest {
    return SHA224Digest(CryptoServicePurpose.PRF)
    }

    static public func createSHA256(): Digest {
    return SHA256Digest.newInstance()
    }

    static public func createSHA256PRF(): Digest {
    return SHA256Digest(CryptoServicePurpose.PRF)
    }

    static public func createSHA384(): Digest {
    return SHA384Digest()
    }

    static public func createSHA384PRF(): Digest {
    return SHA384Digest(CryptoServicePurpose.PRF)
    }

    static public func createSHA512(): Digest {
    return SHA512Digest()
    }

    static public func createSHA512PRF(): Digest {
    return SHA512Digest(CryptoServicePurpose.PRF)
    }

    static public func createSHA512_224(): Digest {
    return SHA512tDigest(224)
    }

    static public func createSHA512_224PRF(): Digest {
    return SHA512tDigest(224, CryptoServicePurpose.PRF)
    }

    static public func createSHA512_256(): Digest {
    return SHA512tDigest(256)
    }

    static public func createSHA512_256PRF(): Digest {
    return SHA512tDigest(256, CryptoServicePurpose.PRF)
    }

    static public func createSHA3_224(): Digest {
    return SHA3Digest(224)
    }

    static public func createSHA3_224PRF(): Digest {
    return SHA3Digest(224, CryptoServicePurpose.PRF)
    }

    static public func createSHA3_256(): Digest {
    return SHA3Digest(256)
    }

    static public func createSHA3_256PRF(): Digest {
    return SHA3Digest(256, CryptoServicePurpose.PRF)
    }

    static public func createSHA3_384(): Digest {
    return SHA3Digest(384)
    }

    static public func createSHA3_384PRF(): Digest {
    return SHA3Digest(384, CryptoServicePurpose.PRF)
    }

    static public func createSHA3_512(): Digest {
    return SHA3Digest(512)
    }

    static public func createSHA3_512PRF(): Digest {
    return SHA3Digest(512, CryptoServicePurpose.PRF)
    }

    static public func createSHAKE128(): Digest {
    return SHAKEDigest(128)
    }

    static public func createSHAKE256(): Digest {
    return SHAKEDigest(256)
    }

    static public func cloneDigest(hashAlg: Digest): Digest {
    return ((Cloner)cloneMap[hashAlg.getAlgorithmName(])).createClone(hashAlg)
    }

}