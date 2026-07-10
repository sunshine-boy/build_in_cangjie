// CRC24.cj — 自动翻译
// 源: org.bouncycastle.bcpg.CRC24
// 模块: bouncycastle::bcpg

class CRC24 {

    public func update(b: Int64) {
    crc ^= b << 16
    for (i in 0..8) {
        let carry: Int64 = ((crc << 8) >> 31) & CRC24_POLY
        crc = (crc << 1) ^ carry
    }
    }

    public func update3(buf: Array<Int8>, off: Int64) {
    update(buf[off + 0] & 0xFF)
    update(buf[off + 1] & 0xFF)
    update(buf[off + 2] & 0xFF)
    }

    public func getValue(): Int64 {
    return crc & 0xFFFFFF
    }

    public func reset() {
    crc = CRC24_INIT
    }

}