// PrincipalUtils.cj — 自动翻译
// 源: org.bouncycastle.jce.provider.PrincipalUtils
// 模块: bouncycastle::jce::provider

use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::RFC4519Style
use bouncycastle::x509::X509AttributeCertificate
use javax::security::auth::x500::X500Principal
use std::security

class PrincipalUtils {

    static public func getEncoded(principal: X500Principal): Array<Int8> {
    let encoding: Array<Int8> = notNull(principal).getEncoded()
    return notNull(encoding)
    }

    static public func notNull(encoding: Array<Int8>): Array<Int8> {
    if (null == encoding)         {
             throw new IllegalStateException() {
    }
    return encoding
    }

}