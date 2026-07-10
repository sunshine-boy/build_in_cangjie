// StreamBlockCipher.cj — 自动翻译
// 源: org.bouncycastle.crypto.StreamBlockCipher
// 模块: bouncycastle::crypto

class for {

    public func getUnderlyingCipher(): BlockCipher {
    return cipher
    }

    public func returnByte(in: Int8): Int8 {
    return calculateByte(in)
    }

    public func processBytes(in: Array<Int8>, inOff: Int64, len: Int64, out: Array<Int8>, outOff: Int64): Int64 {
    if (inOff + len > in.size)        {
            throw new DataLengthException("input buffer too small") {
    }
    if (outOff + len > out.size)        {
            throw new OutputLengthException("output buffer too short") {
    }
    let inStart: Int64 = inOff
    let inEnd: Int64 = inOff + len
    let outStart: Int64 = outOff
    while (inStart < inEnd)        {
             out[outStart++] = calculateByte(in[inStart++]) {
    }
    return len
    }

}