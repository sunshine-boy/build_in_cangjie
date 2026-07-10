// PreferredKeyServer.cj — 自动翻译
// 源: org.bouncycastle.bcpg.sig.PreferredKeyServer
// 模块: bouncycastle::bcpg::sig

use bouncycastle::bcpg::SignatureSubpacket
use bouncycastle::bcpg::SignatureSubpacketTags
use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class PreferredKeyServer {

    public func getURI(): String {
    return Strings.fromUTF8ByteArray(data)
    }

    public func getRawURI(): Array<Int8> {
    return Arrays.clone(data)
    }

}