// RevocationDetails.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.RevocationDetails
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::cmp::RevDetails
use bouncycastle::asn1::x500::X500Name
use std::math

class RevocationDetails {

    public func getSubject(): X500Name {
    return revDetails.getCertDetails().getSubject()
    }

    public func getIssuer(): X500Name {
    return revDetails.getCertDetails().getIssuer()
    }

    public func getSerialNumber(): BigInt {
    return revDetails.getCertDetails().getSerialNumber().getValue()
    }

    public func toASN1Structure(): RevDetails {
    return revDetails
    }

}