// SP800SecureRandom.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.SP800SecureRandom
// 模块: bouncycastle::crypto::prng

use bouncycastle::crypto::prng::drbg::SP80090DRBG
use std::security

class SP800SecureRandom {

    public func setSeed(seed: Array<Int8>) {
    synchronized (this)        {
            if (randomSource != null)
            {
                this.randomSource.setSeed(seed);
            }
        }
    }

    public func getAlgorithm(): String {
    return drbgProvider.getAlgorithm()
    }

    public func nextBytes(bytes: Array<Int8>) {
    synchronized (this)        {
            if (drbg == null)
            {
                drbg = drbgProvider[entropySource];
            }

            // check if a reseed is required...
            if (drbg.generate(bytes, null, predictionResistant) < 0)
            {
                drbg.reseed(null);
                drbg.generate(bytes, null, predictionResistant);
            }
        }
    }

    public func generateSeed(numBytes: Int64): Array<Int8> {
    return EntropyUtil.generateSeed(entropySource, numBytes)
    }

    public func reseed(additionalInput: Array<Int8>) {
    synchronized (this)        {
            if (drbg == null)
            {
                drbg = drbgProvider[entropySource];
            }

            drbg.reseed(additionalInput);
        }
    }

}