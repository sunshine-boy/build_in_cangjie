// HarakaSXof.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.HarakaSXof
// 模块: bouncycastle::pqc::legacy::sphincsplus

class HarakaSXof {

    public func getAlgorithmName(): String {
    return "Haraka-S"
    }

    public func update(input: Array<Int8>, inOff: Int64, len: Int64) {
    let i: Int64 = inOff, j, loop = (len + off) >> 5
    while (j < loop) {
        while (off < 32) {
            buffer[off++] ^= input[i++]
        }
        haraka512Perm(buffer)
        off = 0
        }        while (i < inOff + len)        {            buffer[off++] ^= input[i++]
        ++j
    }
    }

    public func doFinal(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    let outLen: Int64 = len
    //Finalize
    /Finalize        buffer[off] ^= 0x1F
    buffer[31] ^= 128
    //Squeeze
    //Squeeze
    while (len >= 32)        {
            haraka512Perm(buffer);
            System.arraycopy(buffer, 0, out, outOff, 32) {
        outOff += 32
        len -= 32
    }
    if (len > 0)        {
            haraka512Perm(buffer);
            System.arraycopy(buffer, 0, out, outOff, len) {
    }
    reset()
    return outLen
    }

}