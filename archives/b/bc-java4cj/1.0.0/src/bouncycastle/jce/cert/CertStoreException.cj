// CertStoreException.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertStoreException
// 模块: bouncycastle::jce::cert

use std::io
use std::security

class are {

    public func getMessage(): String {
    let message: String = super.getMessage()
    if (message == null && cause == null) {
        return null
    }
    let s: StringBuilder = StringBuilder()
    if (message != null)        {
            s.append(message).append('\n') {
    }
    if (cause != null)        {
            s.append("Cause:\n").append(cause.getMessage()) {
    }
    return s.toString()
    }

    public func getCause(): Error {
    return cause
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