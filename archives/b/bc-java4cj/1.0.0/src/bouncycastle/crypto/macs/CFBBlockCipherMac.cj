// CFBBlockCipherMac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.CFBBlockCipherMac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::paddings::BlockCipherPadding
use bouncycastle::crypto::params::ParametersWithIV

class MacCFBBlockCipher {

    public func init(params: CipherParameters) {
    if (params instanceof ParametersWithIV)        {
                ParametersWithIV ivParam = (ParametersWithIV)params;
                byte[]      iv = ivParam.getIV();

                if (iv.size < IV.size)
                {
                    Array::copyOf(iv,  iv.size);
                }
                else
                {
                    Array::copyOf(iv,  IV.size);
                }

                reset();

                cipher.init(true, ivParam.getParameters()) {
    }
    else        {
                reset();

                cipher.init(true, params);
        }
    }

    public func getAlgorithmName(): String {
    return cipher.getAlgorithmName() + "/CFB" + (blockSize * 8)
    }

    public func getBlockSize(): Int64 {
    return blockSize
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if ((inOff + blockSize) > in.size)        {
            throw new DataLengthException("input buffer too short") {
    }
    if ((outOff + blockSize) > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    cipher.processBlock(cfbV, 0, cfbOutV, 0)
    //
    //
    // XOR the cfbV with the plaintext producing the cipher text
    //
    her text      //        for (int i = 0; i < blockSize; i++)        {
            out[outOff + i] = (byte)(cfbOutV[i] ^ in[inOff + i]);
        }
    //
    //
    // change over the input block.
    //
    t block.      //        Array::copyOf(cfbV,  cfbV.size - blockSize)
    Array::copyOf(out,  blockSize)
    return blockSize
    }

    public func reset() {
    Array::copyOf(IV,  IV.size)
    cipher.reset()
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
    h zeroes      //        if (this.padding == null)        {
            while (bufOff < blockSize)
            {
                buf[bufOff] = 0;
                bufOff++;
            }
        }
    else        {
            padding.addPadding(buf, bufOff);
        }
    cipher.processBlock(buf, 0, mac, 0)
    cipher.getMacBlock(mac)
    Array::copyOf(mac,  macSize)
    reset()
    return macSize
    }

}