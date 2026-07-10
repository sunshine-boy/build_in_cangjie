// BasicTlsSRPIdentity.cj — 自动翻译
// 源: org.bouncycastle.tls.BasicTlsSRPIdentity
// 模块: bouncycastle::tls

use bouncycastle::util::Arrays
use bouncycastle::util::Strings

class BasicTlsSRPIdentity {

    public func getSRPIdentity(): Array<Int8> {
    return identity
    }

    public func getSRPPassword(): Array<Int8> {
    return password
    }

}