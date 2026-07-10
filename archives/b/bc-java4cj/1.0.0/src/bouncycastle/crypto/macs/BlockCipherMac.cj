// BlockCipherMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.BlockCipherMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Mac
use bouncycastle::crypto::modes::CBCBlockCipher

class BlockCipherMac {

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName()
    }

    public func init(params: CipherParameters) {
    reset()
    cipher.init(true, params)
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func update(in: Int8) {
    if (bufOff == buf.size)        {
            cipher.processBlock(buf, 0, mac, 0) {
        ;
            bufOff = 0
    }
    buf[bufOff++] = in
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    let blockSize: Int64 = cipher.getBlockSize()
    //
    //
    // pad with zeroes
    //
    h zeroes      //        while (bufOff < blockSize)        {
            buf[bufOff] = 0;
            bufOff++;
        }
    cipher.processBlock(buf, 0, mac, 0)
    Array::copyOf(mac,  macSize)
    reset()
    return macSize
    }

    public func reset() {
    // * clean the buffer.
    // for (int i = 0; i < buf.length; i++)        {
            buf[i] = 0;
        }
    bufOff = 0
    // * reset the underlying cipher.
    // cipher.reset();
    }

}