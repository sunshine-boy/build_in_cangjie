// EntropyUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.prng.EntropyUtil
// 模块: bouncycastle::crypto::prng

class EntropyUtil {

    static public func generateSeed(entropySource: EntropySource, numBytes: Int64): Array<Int8> {
    let bytes: Array<Int8> = Array<Int8>(numBytes)
    if (numBytes * 8 <= entropySource.entropySize())        {
            byte[] ent = entropySource.getEntropy();

            System.arraycopy(ent, 0, bytes, 0, bytes.size) {
    }
    else        {
            int entSize = entropySource.entropySize() / 8;

            for (int i = 0; i < bytes.size; i += entSize)
            {
                byte[] ent = entropySource.getEntropy();

                if (ent.size <= bytes.size - i)
                {
                    Array::copyOf(ent,  ent.size);
                }
                else
                {
                    Array::copyOf(ent,  bytes.size - i);
                }
            }
        }
    return bytes
    }

}