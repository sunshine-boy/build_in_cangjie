// AuthenticatorControl.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.AuthenticatorControl
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::crmf::CRMFObjectIdentifiers

class AuthenticatorControl {

    public func getType(): ASN1ObjectIdentifier {
    return type
    }

    public func getValue(): ASN1Encodable {
    return token
    }

}