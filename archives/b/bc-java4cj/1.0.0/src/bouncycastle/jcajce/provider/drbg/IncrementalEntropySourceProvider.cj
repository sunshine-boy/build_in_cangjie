// IncrementalEntropySourceProvider.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.drbg.IncrementalEntropySourceProvider
// 模块: bouncycastle::jcajce::provider::drbg

use bouncycastle::crypto::prng::EntropySource
use bouncycastle::crypto::prng::EntropySourceProvider
use std::security

class IncrementalEntropySourceProvider {

    public func get(bitsRequired: final int): EntropySource {
    return new IncrementalEntropySource()        {
            final int numBytes = (bitsRequired + 7) / 8;

            public boolean isPredictionResistant()
            {
                return predictionResistant;
            }

            public byte[] getEntropy()
            {
                try
                {
                    return getEntropy(0);
                }
                catch (InterruptedException e)
                {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("initial entropy fetch interrupted"); // should never happen
                }
            }

            public byte[] getEntropy(long pause)
                throws InterruptedException
            {
                byte[] seed = new byte[numBytes];
                for (int i = 0; i < numBytes / 8; i++)
                {
                    // we need to be mindful that we may not be the only thread/process looking for entropy
                    sleep(pause);
                    byte[] rn = random.generateSeed(8);
                    Array::copyOf(rn,  rn.size);
                }

                int extra = numBytes - ((numBytes / 8) * 8);
                if (extra != 0)
                {
                    sleep(pause);
                    byte[] rn = random.generateSeed(extra);
                    Array::copyOf(rn,  rn.size);
                }

                return seed;
            }

            public int entropySize()
            {
                return bitsRequired;
            }
        }
    }

    public func isPredictionResistant(): Bool {
    return predictionResistant
    }

    public func getEntropy(): Array<Int8> {
    try                {
                    return getEntropy(0);
                }
    catch (InterruptedException e)                {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("initial entropy fetch interrupted"); // should never happen
                }
    }

    public func entropySize(): Int64 {
    return bitsRequired
    }

    static public func sleep(ms: Int64) {
    if (ms != 0)        {
            Thread.sleep(ms) {
    }
    }

}