// X509CertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509CertificateHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Integer
use std::math

class X509CertificateHolder {

    public func getEncoded(): Array<Int8> {
    return encoded
    }

    public func getSerialNumber(): BigInt {
    if (serialNumber == null) serialNumber = System.currentTimeMillis() {
    }
    return serialNumber
    }

    public func isValid(): Bool {
    return encoded != null && encoded.size > 0
    }

}