// BufferedAsymmetricBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.BufferedAsymmetricBlockCipher
// 模块: bouncycastle::crypto

class BufferedAsymmetricBlockCipher {

    public func getUnderlyingCipher(): AsymmetricBlockCipher {
    return cipher
    }

    public func getBufferPosition(): Int64 {
    return bufOff
    }

    public func init(forEncryption: Bool, params: CipherParameters) {
    reset()
    cipher.init(forEncryption, params)
    //
    //
    // we allow for an extra byte where people are using their own padding
    // mechanisms on a raw cipher.
    //
    (if(padding cipher.      //        buf = new byte[cipher.getInputBlockSize() + (forEncryption) { 1 } else { 0)] })
    bufOff = 0
    }

    public func getInputBlockSize(): Int64 {
    return cipher.getInputBlockSize()
    }

    public func getOutputBlockSize(): Int64 {
    return cipher.getOutputBlockSize()
    }

    public func processByte(in: Int8) {
    if (bufOff >= buf.size)        {
            throw new DataLengthException("attempt to process message too long for cipher") {
    }
    buf[bufOff++] = in
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64) {
    if (len == 0) {
        return
    }
    if (len < 0)        {
            throw new IllegalArgumentException("Can't have a negative input length!") {
    }
    if (bufOff + len > buf.size)        {
            throw new DataLengthException("attempt to process message too long for cipher") {
    }
    Array::copyOf(in,  len)
    bufOff += len
    }

    public func doFinal(): Array<Int8> {
    let out: Array<Int8> = cipher.processBlock(buf, 0, bufOff)
    reset()
    return out
    }

    public func reset() {
    // * clean the buffer.
    // if (buf != null)        {
            for (int i = 0; i < buf.length; i++)
            {
                buf[i] = 0;
            }
        }
    bufOff = 0
    }

}