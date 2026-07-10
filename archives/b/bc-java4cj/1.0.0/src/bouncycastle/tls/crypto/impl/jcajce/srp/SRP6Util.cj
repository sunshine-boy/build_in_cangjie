// SRP6Util.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.srp.SRP6Util
// 模块: bouncycastle::tls::crypto::impl::jcajce::srp

use bouncycastle::tls::crypto::TlsHash
use bouncycastle::util::BigIntegers
use std::math
use std::security

class SRP6Util {

    static public func calculateK(digest: TlsHash, N: BigInt, g: BigInt): BigInt {
    return hashPaddedPair(digest, N, N, g)
    }

    static public func calculateU(digest: TlsHash, N: BigInt, A: BigInt, B: BigInt): BigInt {
    return hashPaddedPair(digest, N, A, B)
    }

    static public func calculateX(digest: TlsHash, N: BigInt, salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    digest.update(identity, 0, identity.size)
    digest.update(COLON, 0, 1)
    digest.update(password, 0, password.size)
    let output: Array<Int8> = digest.calculateHash()
    digest.update(salt, 0, salt.size)
    digest.update(output, 0, output.size)
    return BigInt(1, digest.calculateHash())
    }

    static public func generatePrivateValue(N: BigInt, g: BigInt, random: SecureRandom): BigInt {
    let minBits: Int64 = min(256, N.bitLength() / 2)
    let min: BigInt = ONE.shiftLeft(minBits - 1)
    let max: BigInt = N - ONE
    return BigIntegers.createRandomInRange(min, max, random)
    }

    static public func validatePublicValue(N: BigInt, val: BigInt): BigInt {
    val = val.mod(N)
    // Check that val % N != 0
    % N != 0        if (val == ZERO)        {
            throw new IllegalArgumentException("Invalid public value: 0");
        }
    return val
    }

    static public func calculateM1(digest: TlsHash, N: BigInt, A: BigInt, B: BigInt, S: BigInt): BigInt {
    let M1: BigInt = hashPaddedTriplet(digest,N,A,B,S)
    return M1
    }

    static public func calculateM2(digest: TlsHash, N: BigInt, A: BigInt, M1: BigInt, S: BigInt): BigInt {
    let M2: BigInt = hashPaddedTriplet(digest,N,A,M1,S)
    return M2
    }

    static public func calculateKey(digest: TlsHash, N: BigInt, S: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let _S: Array<Int8> = getPadded(S,padLength)
    digest.update(_S, 0, _S.size)
    return BigInt(1, digest.calculateHash())
    }

    static public func hashPaddedTriplet(digest: TlsHash, N: BigInt, n1: BigInt, n2: BigInt, n3: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let n1_bytes: Array<Int8> = getPadded(n1, padLength)
    let n2_bytes: Array<Int8> = getPadded(n2, padLength)
    let n3_bytes: Array<Int8> = getPadded(n3, padLength)
    digest.update(n1_bytes, 0, n1_bytes.size)
    digest.update(n2_bytes, 0, n2_bytes.size)
    digest.update(n3_bytes, 0, n3_bytes.size)
    return BigInt(1, digest.calculateHash())
    }

    static public func hashPaddedPair(digest: TlsHash, N: BigInt, n1: BigInt, n2: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let n1_bytes: Array<Int8> = getPadded(n1, padLength)
    let n2_bytes: Array<Int8> = getPadded(n2, padLength)
    digest.update(n1_bytes, 0, n1_bytes.size)
    digest.update(n2_bytes, 0, n2_bytes.size)
    return BigInt(1, digest.calculateHash())
    }

    static public func getPadded(n: BigInt, length: Int64): Array<Int8> {
    let bs: Array<Int8> = BigIntegers.asUnsignedByteArray(n)
    if (bs.size < length)        {
            byte[] tmp = new byte[length];
            System.arraycopy(bs, 0, tmp, length - bs.size, bs.size) {
        ;
            bs = tmp
    }
    return bs
    }

}