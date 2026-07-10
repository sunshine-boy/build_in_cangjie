// Packet.cj — 自动翻译
// 源: org.bouncycastle.bcpg.Packet
// 模块: bouncycastle::bcpg

class Packet {

    public func getPacketTag(): Int64 {
    return packetTag
    }

    public func hasNewPacketFormat(): Bool {
    return newPacketFormat
    }

    public func isCritical(): Bool {
    return getPacketTag() <= 39
    }

}