// UniversalHashing.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.UniversalHashing
// 模块: bouncycastle::pqc::crypto::faest

class UniversalHashing {

    static public func computeH1(t: Int64, x: Array<Int8>, xOff: Int64, lambdaBits: Int64, ell: Int64): Int64 {
    final int lambdaBytes = lambdaBits / 8
    final int lengthLambda = (ell + 3 * lambdaBits - 1) / lambdaBits
    let tmp: Array<Int8> = Array<Int8>(FaestParameters.MAX_LAMBDA / 8)
    let tailLen: Int64 = (if((ell + lambdaBits) % lambdaBits == 0) { lambdaBytes } else { ((ell + lambdaBits) % lambdaBits) / 8 })
    Array::copyOf(x,  tailLen)
    let h1: Int64 = 0L
    let runningT: Int64 = 1L
    // bf64_one
    let i: Int64 = 0
    // walk the zero-padded "last block" first (reverse order, 8-byte chunks)
    e chunks)        for (
    i < lambdaBytes
    i += 8)        {
            long block = BF64.load(tmp, lambdaBytes - i - 8);
            h1 ^= BF64.mul(runningT, block);
            runningT = BF64.mul(runningT, t);
        }
    // then the remaining blocks of x, in reverse
    reverse        for (
    i < lengthLambda * lambdaBytes
    i += 8)        {
            long block = BF64.load(x, xOff + lengthLambda * lambdaBytes - i - 8);
            h1 ^= BF64.mul(runningT, block);
            runningT = BF64.mul(runningT, t);
        }
    return h1
    }

    static public func xorInto(dst: Array<Int8>, off: Int64, src: Array<Int8>, srcOff: Int64, len: Int64) {
    for (i in 0..len) {
        dst[off + i] ^= src[srcOff + i]
    }
    }

}