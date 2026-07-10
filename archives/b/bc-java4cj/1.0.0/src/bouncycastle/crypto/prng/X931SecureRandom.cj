// X931SecureRandom.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.X931SecureRandom
// 模块: bouncycastle::crypto::prng

use std::security

class X931SecureRandom {

    public func setSeed(seed: Array<Int8>) {
    synchronized (this)        {
            if (randomSource != null)
            {
                this.randomSource.setSeed(seed);
            }
        }
    }

    public func nextBytes(bytes: Array<Int8>) {
    synchronized (this)        {
            // check if a reseed is required...
            if (drbg.generate(bytes, predictionResistant) < 0)
            {
                drbg.reseed();
                drbg.generate(bytes, predictionResistant);
            }
        }
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    return EntropyUtil.generateSeed(drbg.getEntropySource(), numBytes)
    }

}