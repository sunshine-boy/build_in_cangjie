// PKCS5S2ParametersGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::PBEParametersGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::util::DigestFactory

class PKCS5S2ParametersGenerator {

    public func F(S: Array<Int8>, c: Int64, iBuf: Array<Int8>, out: Array<Int8>, outOff: Int64) {
    if (c == 0)        {
            throw new IllegalArgumentException("iteration count must be at least 1.") {
    }
    if (S != null)        {
            hMac.update(S, 0, S.size) {
    }
    hMac.update(iBuf, 0, iBuf.size)
    hMac.doFinal(state, 0)
    Array::copyOf(state,  state.size)
    for (count in 0..c) {
        hMac.update(state, 0, state.size)
        hMac.doFinal(state, 0)
        var j = 0
        while (j != state.size) {
            out[outOff + j] ^= state[j]
            j++
        }
    }
    }

    public func generateDerivedKey(dkLen: Int64): Array<Int8> {
    let hLen: Int64 = hMac.getMacSize()
    let l: Int64 = (dkLen + hLen - 1) / hLen
    let iBuf: Array<Int8> = Array<Int8>(4)
    let outBytes: Array<Int8> = Array<Int8>(l * hLen)
    let outPos: Int64 = 0
    let param: CipherParameters = KeyParameter(password)
    hMac.init(param)
    for (i in 0..= l) {
        // Increment the value in 'iBuf'
        let pos: Int64 = 3
        while (++iBuf[pos] == 0) {
            --pos
        }
        F(salt, iterationCount, iBuf, outBytes, outPos)
        outPos += hLen
    }
    return outBytes
    }

    public func generateDerivedParameters(keySize: Int64): CipherParameters {
    keySize = keySize / 8
    let dKey: Array<Int8> = generateDerivedKey(keySize)
    return KeyParameter(dKey, 0, keySize)
    }

    public func generateDerivedMacParameters(keySize: Int64): CipherParameters {
    return generateDerivedParameters(keySize)
    }

}