// JsseUtils_8.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.JsseUtils_8
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCApplicationProtocolSelector
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCSNIMatcher
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCStandardConstants
use javax::net::ssl::SNIHostName
use javax::net::ssl::SNIMatcher
use javax::net::ssl::SNIServerName
use javax::net::ssl::StandardConstants
use std::collection
use std::security

class JsseUtils_8 {

    public func apply(t: T, u: String): String {
    return selector.select(t, u)
    }

    public func matches(serverName: SNIServerName): Bool {
    return matcher.matches(importSNIServerName(serverName))
    }

    public func select(transport: T, protocols: String): String {
    return selector.apply(transport, protocols)
    }

}