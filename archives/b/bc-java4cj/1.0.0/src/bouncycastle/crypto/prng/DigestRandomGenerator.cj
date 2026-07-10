// DigestRandomGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.DigestRandomGenerator
// 模块: bouncycastle::crypto::prng

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays

class DigestRandomGenerator {

    public func addSeedMaterial(inSeed: Array<Int8>) {
    synchronized (this)        {
            if (!Arrays.isNullOrEmpty(inSeed))
            {
                digestUpdate(inSeed);
            }
            digestUpdate(seed);
            digestDoFinal(seed);
        }
    }

    public func nextBytes(bytes: Array<Int8>) {
    nextBytes(bytes, 0, bytes.size)
    }

    public func cycleSeed() {
    digestUpdate(seed)
    digestAddCounter(seedCounter++)
    digestDoFinal(seed)
    }

    public func generateState() {
    digestAddCounter(stateCounter++)
    digestUpdate(state)
    digestUpdate(seed)
    digestDoFinal(state)
    if ((stateCounter % CYCLE_COUNT) == 0)        {
            cycleSeed() {
    }
    }

    public func digestAddCounter(seed: Int64) {
    var i = 0
    while (i != 8) {
        digest.update((byte)seed)
        seed >>>= 8
        i++
    }
    }

    public func digestUpdate(inSeed: Array<Int8>) {
    digest.update(inSeed, 0, inSeed.size)
    }

    public func digestDoFinal(result: Array<Int8>) {
    digest.doFinal(result, 0)
    }

}