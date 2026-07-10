// CertPathBuilderException.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertPathBuilderException
// 模块: bouncycastle::jce::cert

use std::io
use std::security

class are {

    public func getCause(): Error {
    return cause
    }

    public func getMessage(): String {
    let message: String = super.getMessage()
    if (message == null && cause == null) {
        return null
    }
    if (cause != null)        {
            return cause.getMessage() {
    }
    return message
    }

    public func toString(): String {
    let message: String = getMessage()
    if (message == null) {
        return ""
    }
    return message
    }

    public func printStackTrace() {
    printStackTrace(stderr)
    }

}