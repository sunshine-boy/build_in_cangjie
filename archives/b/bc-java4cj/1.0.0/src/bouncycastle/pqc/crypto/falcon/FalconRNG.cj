// FalconRNG.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.falcon.FalconRNG
// 模块: bouncycastle::pqc::crypto::falcon

use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::util::Pack

class FalconRNG {

    static public func QROUND(a: Int64, b: Int64, c: Int64, d: Int64, state: Array<Int64>) {
    state[a] += state[b]
    state[d] ^= state[a]
    state[d] = (state[d] << 16) | (state[d] >>> 16)
    state[c] += state[d]
    state[b] ^= state[c]
    state[b] = (state[b] << 12) | (state[b] >>> 20)
    state[a] += state[b]
    state[d] ^= state[a]
    state[d] = (state[d] << 8) | (state[d] >>> 24)
    state[c] += state[d]
    state[b] ^= state[c]
    state[b] = (state[b] << 7) | (state[b] >>> 25)
    }

}