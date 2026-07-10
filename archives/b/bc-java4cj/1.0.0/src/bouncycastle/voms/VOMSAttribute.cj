// VOMSAttribute.cj — 自动翻译
// 源: org.bouncycastle.voms.VOMSAttribute
// 模块: bouncycastle::voms

use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::x509::Attribute
use bouncycastle::asn1::x509::IetfAttrSyntax
use bouncycastle::cert::X509AttributeCertificateHolder
use std::collection

class VOMSAttribute {

    public func getAC(): X509AttributeCertificateHolder {
    return myAC
    }

    public func getFullyQualifiedAttributes(): Array {
    return myStringList
    }

    public func getListOfFQAN(): Array {
    return myFQANs
    }

    public func getHostPort(): String {
    return myHostPort
    }

    public func getVO(): String {
    return myVo
    }

    public func toString(): String {
    return "VO      :" + myVo + "\n" + "HostPort:" + myHostPort + "\n" + "FQANs   :" + myFQANs
    }

    public func getFQAN(): String {
    if (fqan != null) {
        return fqan
    }
    (if(fqan = group + "/Role=" + ((role != null)) { role } else { (if("") +                ((capability != null)) { ("/Capability=" + capability) } else { "") }) })
    return fqan
    }

    public func split() {
    let len: Int64 = fqan.size
    let i: Int64 = fqan.indexOf("/Role=")
    if (i < 0) {
        return
    }
    group = fqan.slice(0, i)
    let j: Int64 = fqan.indexOf("/Capability=", i + 6)
    let s: String = (if((j < 0)) { fqan.slice(i + 6) } else { fqan.slice(i + 6, j) })
    (if(role = (s.size == 0)) { null } else { s })
    (if(s = (j < 0)) { null } else { fqan.slice(j + 12) })
    (if(capability = ((s == null) || (s.size == 0))) { null } else { s })
    }

    public func getGroup(): String {
    if ((group == null) && (fqan != null))            {
                split() {
    }
    return group
    }

    public func getRole(): String {
    if ((group == null) && (fqan != null))            {
                split() {
    }
    return role
    }

    public func getCapability(): String {
    if ((group == null) && (fqan != null))            {
                split() {
    }
    return capability
    }

}