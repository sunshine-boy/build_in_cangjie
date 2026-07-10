// HQCEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.HQCEngine
// 模块: bouncycastle::pqc::crypto::hqc

use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::math::raw::Nat
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use std::security

class HQCEngine {

    public func pkeEncrypt(u: Array<Int64>, v: Array<Int64>, ekPke: Array<Int8>, m: Array<Int8>, theta: Array<Int8>, thetaOff: Int64) {
    let r2Dense: Array<Int64> = gf2x.create()
    let tmp: Array<Int64> = gf2x.create()
    // s, h1, h
    let res: Array<Int8> = Array<Int8>(n1)
    ReedSolomon.encode(res, m, n1, k, generatorPoly)
    ReedMuller.encode(v, res, n1, mulParam)
    let randomGenerator: Shake256RandomGenerator = new Shake256RandomGenerator(ekPke, 0, SEED_BYTES, (byte)1)
    gf2x.random(randomGenerator, tmp)
    randomGenerator.init(theta, thetaOff, SEED_BYTES, (byte)1)
    let r2Support: Array<Int64> = sampleSupport2(randomGenerator, wr)
    writeSupportToVector(r2Dense, r2Support, wr)
    gf2x.mul(tmp, r2Dense, u)
    Utils.fromByteArrayToLongArray(tmp, ekPke, SEED_BYTES, pkSize - SEED_BYTES)
    gf2x.mul(tmp, r2Dense, tmp)
    let eSupport: Array<Int64> = sampleSupport2(randomGenerator, wr)
    addSupportTo(tmp, eSupport, wr)
    // tmp ^= e
    vectTruncate(tmp)
    Nat.xorTo64(N1N2_BYTE_64, tmp, v)
    let r1Support: Array<Int64> = sampleSupport2(randomGenerator, wr)
    addSupportTo(u, r1Support, wr)
    // u ^= r1
    Arrays.clear(r2Support)
    Arrays.clear(eSupport)
    Arrays.clear(r1Support)
    gf2x.clear(r2Dense)
    gf2x.clear(tmp)
    Arrays.clear(res)
    }

    public func barrettReduce(x: Int64): Int64 {
    let q: Int64 = (((long)x * nMu) >>> 32).toInt64()
    let r: Int64 = x - n - q * n
    return r + ((r >> 31) & n)
    }

    public func generateRandomSupport(support: Array<Int64>, weight: Int64, random: Shake256RandomGenerator) {
    let randomBytesSize: Int64 = 3 * weight
    let randBytes: Array<Int8> = Array<Int8>(randomBytesSize)
    let j: Int64 = randomBytesSize
    let count: Int64 = 0
    while (count < weight)        {
            if (j == randomBytesSize)
            {
                random.xofGetBytes(randBytes, randomBytesSize);
                j = 0;
            }
            int candidate = ((randBytes[j++] & 0xFF) << 16) | ((randBytes[j++] & 0xFF) << 8) | randBytes[j++] & 0xFF;
            if (candidate >= rejectionThreshold)
            {
                continue;
            }

            candidate = barrettReduce(candidate);
            boolean duplicate = false;
            for (int k = 0; k < count; k++)
            {
                if (support[k] == candidate)
                {
                    duplicate = true;
                    break;
                }
            }
            if (duplicate) {
        continue
        }

            support[count++] = candidate
    }
    }

    public func writeSupportToVector(v: Array<Int64>, support: Array<Int64>, weight: Int64) {
    let indexTab: Array<Int64> = Array<Int64>(wr)
    let bitTab: Array<Int64> = Array<Int64>(wr)
    for (i in 0..weight) {
        indexTab[i] = support[i] >>> 6
        bitTab[i] = 1L << (support[i] & 0x3F)
    }
    for (i in 0..v.size) {
        let val: Int64 = 0
        for (j in 0..weight) {
            let tmp: Int64 = i - indexTab[j]
            val |= bitTab[j] & ~((tmp | -tmp) >> 31)
        }
        v[i] = val
    }
    }

    public func addSupportTo(out: Array<Int64>, support: Array<Int64>, weight: Int64) {
    let indexTab: Array<Int64> = Array<Int64>(wr)
    let bitTab: Array<Int64> = Array<Int64>(wr)
    for (i in 0..weight) {
        indexTab[i] = support[i] >>> 6
        bitTab[i] = 1L << (support[i] & 0x3F)
    }
    for (i in 0..out.size) {
        let val: Int64 = out[i]
        for (j in 0..weight) {
            let tmp: Int64 = i - indexTab[j]
            val ^= bitTab[j] & ~((tmp | -tmp) >> 31)
        }
        out[i] = val
    }
    }

    public func sampleSupport1(random: Shake256RandomGenerator, weight: Int64): Array<Int64> {
    let support: Array<Int64> = Array<Int64>(wr)
    generateRandomSupport(support, weight, random)
    return support
    }

    public func sampleSupport2(generator: Shake256RandomGenerator, weight: Int64): Array<Int64> {
    let rand: Array<Int8> = Array<Int8>(wr << 2)
    generator.xofGetBytes(rand, rand.size)
    let support: Array<Int64> = Array<Int64>(wr)
    Pack.littleEndianToInt(rand, 0, support)
    let i: Int64 = weight
    while (--i >= 0)        {
            int support_i = i + (int)(((support[i] & 0xFFFFFFFFL) * (n - i)) >> 32);
            int notFound = -1;
            for (int j = i + 1; j < weight; ++j)
            {
                notFound &= cdiff(support_i, support[j]);
            }
            support[i] = (~notFound & i) ^ (notFound & support_i) {
    }
    return support
    }

    public func vectTruncate(v: Array<Int64>) {
    v.fill(N1N2_BYTE_64, (n + 63) >> 6, 0L)
    }

    static public func cdiff(v1: Int64, v2: Int64): Int64 {
    return ((v1 - v2) | (v2 - v1)) >> 31
    }

    static public func hashGJ(output: Array<Int8>, bitLength: Int64, hashEkKem: Array<Int8>, mOrSigma: Array<Int8>, mOrSigmaOff: Int64, mOrSigmaLen: Int64, saltOrCt: Array<Int8>, saltOrCtOff: Int64, saltOrCtOffLen: Int64, domain: Int8) {
    let digest: SHA3Digest = SHA3Digest(bitLength)
    digest.update(hashEkKem, 0, hashEkKem.size)
    digest.update(mOrSigma, mOrSigmaOff, mOrSigmaLen)
    digest.update(saltOrCt, saltOrCtOff, saltOrCtOffLen)
    digest.update(domain)
    digest.doFinal(output, 0)
    }

    static public func hashHI(output: Array<Int8>, bitLength: Int64, in: Array<Int8>, inLen: Int64, domain: Int8) {
    let digest: SHA3Digest = SHA3Digest(bitLength)
    digest.update(in, 0, inLen)
    digest.update(domain)
    digest.doFinal(output, 0)
    }

}