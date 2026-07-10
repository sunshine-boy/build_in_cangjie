// CMPCertificate.cj — 自动翻译
// 源: org.bouncycastle.cmp.CMPCertificate
// 模块: bouncycastle::cmp

use bouncycastle::asn1::ASN1Integer
use std::math

class CMPCertificate {

    public func getEncoded(): Array<Int8> {
    return certData
    }

    public func getSerialNumber(): BigInt {
    if (serialNumber == null) serialNumber = System.currentTimeMillis() {
    }
    return serialNumber
    }

    public func isValid(): Bool {
    return certData != null && certData.size > 0
    }

}