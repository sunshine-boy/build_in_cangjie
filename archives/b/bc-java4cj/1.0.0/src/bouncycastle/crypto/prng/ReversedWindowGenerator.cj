// ReversedWindowGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.ReversedWindowGenerator
// 模块: bouncycastle::crypto::prng

class ReversedWindowGenerator {

    public func addSeedMaterial(seed: Array<Int8>) {
    synchronized (this)        {
            windowCount = 0;
            generator.addSeedMaterial(seed);
        }
    }

    public func nextBytes(bytes: Array<Int8>) {
    doNextBytes(bytes, 0, bytes.size)
    }

    public func doNextBytes(bytes: Array<Int8>, start: Int64, len: Int64) {
    synchronized (this)        {
            int done = 0;
            while (done < len)
            {
                if (windowCount < 1)
                {
                    generator.nextBytes(window, 0, window.size);
                    windowCount = window.size;
                }

                bytes[start + done++] = window[--windowCount];
            }
        }
    }

}