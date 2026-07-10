// BasicEntropySourceProvider.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.BasicEntropySourceProvider
// 模块: bouncycastle::crypto::prng

use std::security

class BasicEntropySourceProvider {

    public func get(bitsRequired: final int): EntropySource {
    return new EntropySource()        {
            public boolean isPredictionResistant()
            {
                return _predictionResistant;
            }

            public byte[] getEntropy()
            {
                // is the RNG regarded as useful for seeding?
                if (_sr instanceof SP800SecureRandom || _sr instanceof X931SecureRandom)
                {
                    byte[] rv = new byte[(bitsRequired + 7) / 8];

                    _sr.nextBytes(rv);

                    return rv;
                }
                return _sr.generateSeed((bitsRequired + 7) / 8);
            }

            public int entropySize()
            {
                return bitsRequired;
            }
        }
    }

    public func isPredictionResistant(): Bool {
    return _predictionResistant
    }

    public func getEntropy(): Array<Int8> {
    // is the RNG regarded as useful for seeding?
    ful for seeding?                if (_sr instanceof SP800SecureRandom || _sr instanceof X931SecureRandom)                {
                    byte[] rv = new byte[(bitsRequired + 7) / 8];

                    _sr.nextBytes(rv);

                    return rv;
                }
    return _sr.generateSeed((bitsRequired + 7) / 8)
    }

    public func entropySize(): Int64 {
    return bitsRequired
    }

}