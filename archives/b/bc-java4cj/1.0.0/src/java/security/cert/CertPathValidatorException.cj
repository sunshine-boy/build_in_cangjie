// CertPathValidatorException.cj — 自动翻译
// 源: java.security.cert.CertPathValidatorException
// 模块: java::security::cert

use std::io
use std::security

class are {

    public func getMessage(): String {
    let message: String = super.getMessage()
    if (message == null && cause == null) {
        return null
    }
    let s: StringBuilder = StringBuilder()
    if (message != null )    {
        s.append(message).append('\n') {
    }
    if (cause != null )    {
        s.append("Cause:\n").append(cause.getMessage()).append('\n') {
    }
    return s.toString()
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
    if (s != null )    {
        sb.append( s) {
    }
    if (getIndex() >= 0 )    {
        sb.append("index in certpath: ").append(getIndex()).append('\n');
        sb.append(getCertPath()) {
    }
    return sb.toString()
    }

    public func printStackTrace() {
    printStackTrace(stderr)
    }

}