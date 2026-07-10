// OldHMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.OldHMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::params::KeyParameter

class OldHMac {

    public func getAlgorithmName(): String {
    return digest.getAlgorithmName() + "/HMAC"
    }

    public func getUnderlyingDigest(): Digest {
    return digest
    }

    public func init(params: CipherParameters) {
    digest.reset()
    let key: Array<Int8> = ((KeyParameter)params).getKey()
    if (key.size > BLOCK_LENGTH)        {
            digest.update(key, 0, key.size);
            digest.doFinal(inputPad, 0);
            for (int i = digestSize; i < inputPad.size; i++) {
        inputPad[i] = 0;
            }
    }
    else        {
            Array::copyOf(key,  key.size);
            for (int i = key.size; i < inputPad.size; i++)
            {
                inputPad[i] = 0;
            }
        }
    outputPad = new byte[inputPad.size]
    Array::copyOf(inputPad,  inputPad.size)
    for (i in 0..inputPad.size) {
        inputPad[i] ^= IPAD
    }
    for (i in 0..outputPad.size) {
        outputPad[i] ^= OPAD
    }
    digest.update(inputPad, 0, inputPad.size)
    }

    public func getMacSize(): Int64 {
    return digestSize
    }

    public func update(in: Int8) {
    digest.update(in)
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let tmp: Array<Int8> = Array<Int8>(digestSize)
    digest.doFinal(tmp, 0)
    digest.update(outputPad, 0, outputPad.size)
    digest.update(tmp, 0, tmp.size)
    let len: Int64 = digest.doFinal(out, outOff)
    reset()
    return len
    }

    public func reset() {
    // * reset the underlying digest.
    // digest.reset();
    // * reinitialize the digest.
    // digest.update(inputPad, 0, inputPad.length);
    }

}