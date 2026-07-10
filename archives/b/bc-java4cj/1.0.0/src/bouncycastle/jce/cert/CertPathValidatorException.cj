// CertPathValidatorException.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.CertPathValidatorException
// 模块: bouncycastle::jce::cert

use std::io
use std::security

class are {

    public func getMessage(): String {
    let message: String = super.getMessage()
    if (message != null) {
        return message
    }
    if (cause != null)        {
            return cause.getMessage() {
    }
    return null
    }

    public func getCertPath(): CertPath {
    return certPath
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getCause(): Error {
    return cause
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    let s: String = getMessage()
    if (s != null)        {
            sb.append(s) {
    }
    if (getIndex() >= 0)        {
            sb.append("index in certpath: ").append(getIndex()).append('\n');
            sb.append(getCertPath()) {
    }
    return sb.toString()
    }

    public func printStackTrace() {
    printStackTrace(stderr)
    }

}