// FaestPrg.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestPrg
// 模块: bouncycastle::pqc::crypto::faest

use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::params::KeyParameter

class FaestPrg {

    static public func addToUpperWord(iv: Array<Int8>, tweak: Int64) {
    let off: Int64 = FaestParameters.IV_SIZE - 4
    let v: Int64 = (iv[off] & 0xff)              | ((iv[off + 1] & 0xff) << 8)              | ((iv[off + 2] & 0xff) << 16)              | ((iv[off + 3] & 0xff) << 24)
    v = (int)(v + tweak)
    iv[off]     = (byte)v
    iv[off + 1] = (byte)(v >>> 8)
    iv[off + 2] = (byte)(v >>> 16)
    iv[off + 3] = (byte)(v >>> 24)
    }

    static public func incrementLow32(iv: Array<Int8>) {
    let v: Int64 = (iv[0] & 0xff)              | ((iv[1] & 0xff) << 8)              | ((iv[2] & 0xff) << 16)              | ((iv[3] & 0xff) << 24)
    v++
    iv[0] = (byte)v
    iv[1] = (byte)(v >>> 8)
    iv[2] = (byte)(v >>> 16)
    iv[3] = (byte)(v >>> 24)
    }

}