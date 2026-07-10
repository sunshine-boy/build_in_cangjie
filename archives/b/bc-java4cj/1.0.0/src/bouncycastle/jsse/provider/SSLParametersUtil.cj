// SSLParametersUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.SSLParametersUtil
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIMatcher
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCSSLParameters
use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use javax::net::ssl::SSLParameters
use std
use std::collection

class SSLParametersUtil {

    static public func get(obj: Any, method: Method): Any {
    return ReflectionUtil.invokeGetter(obj, method)
    }

    static public func set(obj: Any, method: Method, arg: Any) {
    ReflectionUtil.invokeSetter(obj, method, arg)
    }

}