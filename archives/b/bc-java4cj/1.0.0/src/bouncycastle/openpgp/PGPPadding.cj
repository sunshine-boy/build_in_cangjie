// PGPPadding.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPadding
// 模块: bouncycastle::openpgp

use bouncycastle::bcpg::BCPGInputStream
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::Packet
use bouncycastle::bcpg::PacketFormat
use bouncycastle::bcpg::PaddingPacket
use bouncycastle::crypto::CryptoServicesRegistrar
use std::io
use std::security

class PGPPadding {

    static public func padLen(random: SecureRandom): Int64 {
    return random.nextInt() % (MAX_PADDING_LEN - MIN_PADDING_LEN + 1)
    }

    public func getPadding(): Array<Int8> {
    return p.getPadding()
    }

    public func encode(outStream: OutputStream) {
    let pOut: BCPGOutputStream = BCPGOutputStream.wrap(outStream)
    p.encode(pOut)
    }

    public func getEncoded(): Array<Int8> {
    return getEncoded(PacketFormat.ROUNDTRIP)
    }

}