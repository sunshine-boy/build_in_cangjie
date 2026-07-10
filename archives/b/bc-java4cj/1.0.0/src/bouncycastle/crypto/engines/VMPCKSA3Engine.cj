// VMPCKSA3Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.VMPCKSA3Engine
// 模块: bouncycastle::crypto::engines

class VMPCKSA3Engine {

    public func getAlgorithmName(): String {
    return "VMPC-KSA3"
    }

    public func initKey(keyBytes: Array<Int8>, ivBytes: Array<Int8>) {
    s = 0
    P = new byte[256]
    for (i in 0..256) {
        P[i] = (byte) i
    }
    for (m in 0..768) {
        s = P[(s + P[m & 0xff] + keyBytes[m % keyBytes.size]) & 0xff]
        let temp: Int8 = P[m & 0xff]
        P[m & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    for (m in 0..768) {
        s = P[(s + P[m & 0xff] + ivBytes[m % ivBytes.size]) & 0xff]
        let temp: Int8 = P[m & 0xff]
        P[m & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    for (m in 0..768) {
        s = P[(s + P[m & 0xff] + keyBytes[m % keyBytes.size]) & 0xff]
        let temp: Int8 = P[m & 0xff]
        P[m & 0xff] = P[s & 0xff]
        P[s & 0xff] = temp
    }
    n = 0
    }

}