// ECCSIKeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ECCSIKeyGenerationParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class encapsulates {

    public func component(): key {
    @code ECCSIKeyGenerationParameters
    }

    public func getId(): Array<Int8> {
    return Arrays.clone(id)
    }

    public func getKPAK(): ECPoint {
    return kpak
    }

    public func computeSSK(hs_v: BigInt): BigInt {
    return ksak.append(hs_v).mod(q)
    }

    public func getQ(): BigInt {
    return q
    }

    public func getG(): ECPoint {
    return G
    }

    public func getDigest(): Digest {
    return digest
    }

    public func getN(): Int64 {
    return n
    }

}