// PaddingPacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.PaddingPacket
// 模块: bouncycastle::bcpg

use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io
use std::security

class PaddingPacket {

    static public func randomBytes(octetCount: Int64, random: SecureRandom): Array<Int8> {
    if (octetCount <= 0)        {
            throw new IllegalArgumentException("Octet count MUST NOT be 0 nor negative.") {
    }
    let bytes: Array<Int8> = Array<Int8>(octetCount)
    random.nextBytes(bytes)
    return bytes
    }

    public func getPadding(): Array<Int8> {
    return Arrays.clone(padding)
    }

    public func encode(pOut: BCPGOutputStream) {
    pOut.writePacket(hasNewPacketFormat(), PacketTags.PADDING, padding)
    }

}