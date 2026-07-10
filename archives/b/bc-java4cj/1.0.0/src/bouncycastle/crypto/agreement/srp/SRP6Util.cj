// SRP6Util.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.srp.SRP6Util
// 模块: bouncycastle::crypto::agreement::srp

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::util::BigIntegers
use std::math
use std::security

class SRP6Util {

    static public func calculateK(digest: Digest, N: BigInt, g: BigInt): BigInt {
    return hashPaddedPair(digest, N, N, g)
    }

    static public func calculateU(digest: Digest, N: BigInt, A: BigInt, B: BigInt): BigInt {
    return hashPaddedPair(digest, N, A, B)
    }

    static public func calculateX(digest: Digest, N: BigInt, salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(identity, 0, identity.size)
    digest.update((byte)':')
    digest.update(password, 0, password.size)
    digest.doFinal(output, 0)
    digest.update(salt, 0, salt.size)
    digest.update(output, 0, output.size)
    digest.doFinal(output, 0)
    return BigInt(1, output)
    }

    static public func generatePrivateValue(digest: Digest, N: BigInt, g: BigInt, random: SecureRandom): BigInt {
    let minBits: Int64 = min(256, N.bitLength() / 2)
    let min: BigInt = ONE.shiftLeft(minBits - 1)
    let max: BigInt = N - ONE
    return BigIntegers.createRandomInRange(min, max, random)
    }

    static public func validatePublicValue(N: BigInt, val: BigInt): BigInt {
    val = val.mod(N)
    // Check that val % N != 0
    % N != 0        if (val == ZERO)        {
            throw new CryptoException("Invalid public value: 0");
        }
    return val
    }

    static public func calculateM1(digest: Digest, N: BigInt, A: BigInt, B: BigInt, S: BigInt): BigInt {
    let M1: BigInt = hashPaddedTriplet(digest, N, A, B, S)
    return M1
    }

    static public func calculateM2(digest: Digest, N: BigInt, A: BigInt, M1: BigInt, S: BigInt): BigInt {
    let M2: BigInt = hashPaddedTriplet(digest, N, A, M1, S)
    return M2
    }

    static public func calculateKey(digest: Digest, N: BigInt, S: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let _S: Array<Int8> = getPadded(S, padLength)
    digest.update(_S, 0, _S.size)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(1, output)
    }

    static public func hashPaddedTriplet(digest: Digest, N: BigInt, n1: BigInt, n2: BigInt, n3: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let n1_bytes: Array<Int8> = getPadded(n1, padLength)
    let n2_bytes: Array<Int8> = getPadded(n2, padLength)
    let n3_bytes: Array<Int8> = getPadded(n3, padLength)
    digest.update(n1_bytes, 0, n1_bytes.size)
    digest.update(n2_bytes, 0, n2_bytes.size)
    digest.update(n3_bytes, 0, n3_bytes.size)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(1, output)
    }

    static public func hashPaddedPair(digest: Digest, N: BigInt, n1: BigInt, n2: BigInt): BigInt {
    let padLength: Int64 = (N.bitLength() + 7) / 8
    let n1_bytes: Array<Int8> = getPadded(n1, padLength)
    let n2_bytes: Array<Int8> = getPadded(n2, padLength)
    digest.update(n1_bytes, 0, n1_bytes.size)
    digest.update(n2_bytes, 0, n2_bytes.size)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(1, output)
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