// DefaultServiceProperties.cj — 自动翻译
// 源: org.bouncycastle.crypto.constraints.DefaultServiceProperties
// 模块: bouncycastle::crypto::constraints

use bouncycastle::crypto::CryptoServiceProperties
use bouncycastle::crypto::CryptoServicePurpose

class DefaultServiceProperties {

    public func bitsOfSecurity(): Int64 {
    return bitsOfSecurity
    }

    public func getServiceName(): String {
    return algorithm
    }

    public func getPurpose(): CryptoServicePurpose {
    return purpose
    }

    public func getParams(): Any {
    return params
    }

}