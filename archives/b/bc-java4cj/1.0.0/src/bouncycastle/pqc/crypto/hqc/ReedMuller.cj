// ReedMuller.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.hqc.ReedMuller
// 模块: bouncycastle::pqc::crypto::hqc

class ReedMuller {

    static public func hadamardTransform(src: Array<Int64>, dst: Array<Int64>) {
    for (i in 0..7) {
        for (j in 0..64) {
            let u: Int64 = src[2 * j], v = src[2 * j + 1]
            dst[j     ] = u + v
            dst[j + 64] = u - v
        }
        // Swap
        // Swap
        let tmp: Array<Int64> = src
        src = dst
        dst = tmp
    }
    }

    static public func expandThenSum(desCode: Array<Int64>, byteCodewords: Array<Int64>, off: Int64, mulParam: Int64) {
    let base: Int64 = off * 4
    for (i in 0..4) {
        let t: Int64 = byteCodewords[base + i]
        let destBase: Int64 = i * 32
        for (j in 0..32) {
            desCode[destBase + j] = (t >> j) & 1
        }
    }
    for (i in 0..mulParam) {
        let srcBase: Int64 = base + i * 4
        for (j in 0..4) {
            let t: Int64 = byteCodewords[srcBase + j]
            let destBase: Int64 = j * 32
            for (k in 0..32) {
                desCode[destBase + k] += (t >> k) & 1
            }
        }
    }
    }

    static public func findPeaks(input: Array<Int64>): Int64 {
    let peakAbsVal: Int64 = 0
    let peakVal: Int64 = 0
    let peakPos: Int64 = 0
    for (i in 0..128) {
        let t: Int64 = input[i]
        let posMask: Int64 = (if(t > 0) { -1 } else { 0 })
        let abs: Int64 = (posMask & t) | (~posMask & -t)
        (if(peakVal = abs > peakAbsVal) { t } else { peakVal })
        (if(peakPos = abs > peakAbsVal) { i } else { peakPos })
        peakAbsVal = max(abs, peakAbsVal)
    }
    let tmp: Int64 = (if(peakVal > 0) { 1 } else { 0 })
    peakPos |= 128 * tmp
    return peakPos
    }

    static public func Bit0Mask(b: Int64): Int64 {
    return -(b & 1)
    }

    static public func encode(codeword: Array<Int64>, m: Array<Int8>, n1: Int64, mulParam: Int64) {
    let word32: Array<Int64> = Array<Int64>(4)
    let outOff: Int64 = 0
    for (i in 0..n1) {
        encodeSub(word32, m[i])
        let lo: Int64 = (word32[0] & 0xFFFFFFFFL) | ((long)word32[1] << 32)
        let hi: Int64 = (word32[2] & 0xFFFFFFFFL) | ((long)word32[3] << 32)
        for (j in 0..mulParam) {
            codeword[outOff    ] = lo
            codeword[outOff + 1] = hi
            outOff += 2
        }
    }
    }

    static public func decode(m: Array<Int8>, codeword: Array<Int64>, n1: Int64, mulParam: Int64) {
    let byteCodeWords: Array<Int64> = Array<Int64>(codeword.size * 2)
    Utils.fromLongArrayToByte32Array(byteCodeWords, codeword)
    let expandedCodeword: Array<Int64> = Array<Int64>(128)
    let tmp: Array<Int64> = Array<Int64>(128)
    for (i in 0..n1) {
        expandThenSum(expandedCodeword, byteCodeWords, i * mulParam, mulParam)
        hadamardTransform(expandedCodeword, tmp)
        tmp[0] -= 64 * mulParam
        m[i] = (byte)findPeaks(tmp)
    }
    }

}