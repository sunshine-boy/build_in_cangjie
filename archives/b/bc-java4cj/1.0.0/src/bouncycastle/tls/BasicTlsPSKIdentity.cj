// BasicTlsPSKIdentity.cj — 自动翻译
// 源: org.bouncycastle.tls.BasicTlsPSKIdentity
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class BasicTlsPSKIdentity {

    public func skipIdentityHint() {
    }

    public func notifyIdentityHint(psk_identity_hint: Array<Int8>) {
    }

    public func getPSKIdentity(): Array<Int8> {
    return identity
    }

    public func getPSK(): Array<Int8> {
    return Arrays.clone(psk)
    }

}