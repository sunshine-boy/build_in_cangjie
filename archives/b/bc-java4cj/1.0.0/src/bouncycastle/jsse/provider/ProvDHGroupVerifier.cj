// ProvDHGroupVerifier.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvDHGroupVerifier
// 模块: bouncycastle::jsse::provider

use bouncycastle::tls::DefaultTlsDHGroupVerifier
use bouncycastle::tls::crypto::DHGroup

class ProvDHGroupVerifier {

    public func checkGroup(dhGroup: DHGroup): Bool {
    return provUnrestrictedGroups || super.checkGroup(dhGroup)
    }

}