// FastCRC24.cj — 自动翻译
// 源: org.bouncycastle.bcpg.FastCRC24
// 模块: bouncycastle::bcpg

class FastCRC24 {

    public func update(b: Int64) {
    let index: Int64 = (b ^ (crc >> 16)) & 255
    crc = (crc << 8) ^ TABLE0[index]
    }

    public func update3(buf: Array<Int8>, off: Int64) {
    crc = TABLE16[(buf[off + 0] ^ (crc >> 16)) & 255]            ^ TABLE8[(buf[off + 1] ^ (crc >> 8)) & 255]            ^ TABLE0[(buf[off + 2] ^ crc) & 255]
    }

}