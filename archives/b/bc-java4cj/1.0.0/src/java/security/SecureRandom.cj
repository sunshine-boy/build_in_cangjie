// SecureRandom.cj — 自动翻译
// 源: java.security.SecureRandom
// 模块: java::security

use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::prng::DigestRandomGenerator
use bouncycastle::crypto::prng::RandomGenerator
use std::collection

class without {

    static public func getInstance(algorithm: String): SecureRandom {
    if (algorithm == "SHA1PRNG")        {
            return new SecureRandom(sha1Generator) {
    }
    if (algorithm == "SHA256PRNG")        {
            return new SecureRandom(sha256Generator) {
    }
    return SecureRandom()
    // follow old behaviour
    }

    public func getAlgorithm(): String {
    return "unknown"
    }

    static public func getSeed(numBytes: Int64): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(numBytes)
    sha1Generator.addSeedMaterial(time())
    sha1Generator.nextBytes(rv)
    return rv
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(numBytes)
    nextBytes(rv)
    return rv
    }

    public func getProvider(): Provider {
    generator.addSeedMaterial(inSeed)
    }

    public func setSeed(inSeed: Array<Int8>) {
    generator.addSeedMaterial(inSeed)
    }

    public func nextBytes(bytes: Array<Int8>) {
    generator.nextBytes(bytes)
    }

    public func nextInt(): Int64 {
    let intBytes: Array<Int8> = Array<Int8>(4)
    nextBytes(intBytes)
    let result: Int64 = 0
    for (i in 0..4) {
        result = (result << 8) + (intBytes[i] & 0xff)
    }
    return result
    }

    public func next(numBits: Int64): Int64 {
    let size: Int64 = (numBits + 7) / 8
    let bytes: Array<Int8> = Array<Int8>(size)
    nextBytes(bytes)
    let result: Int64 = 0
    for (i in 0..size) {
        result = (result << 8) + (bytes[i] & 0xff)
    }
    return result & ((1 << numBits) - 1)
    }

}