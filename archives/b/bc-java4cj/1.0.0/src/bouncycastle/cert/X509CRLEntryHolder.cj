// X509CRLEntryHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509CRLEntryHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::TBSCertList
use std::collection
use std::math

class for {

    public func getSerialNumber(): BigInt {
    return entry.getUserCertificate().getValue()
    }

    public func getRevocationDate(): Date {
    return entry.getRevocationDate().getDate()
    }

    public func hasExtensions(): Bool {
    return entry.hasExtensions()
    }

    public func getCertificateIssuer(): GeneralNames {
    return this.ca
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    let extensions: Extensions = entry.getExtensions()
    if (extensions != null)        {
            return extensions.getExtension(oid) {
    }
    return null
    }

    public func getExtensions(): Extensions {
    return entry.getExtensions()
    }

    public func getExtensionOIDs(): Array {
    return CertUtils.getExtensionOIDs(entry.getExtensions())
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return CertUtils.getCriticalExtensionOIDs(entry.getExtensions())
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return CertUtils.getNonCriticalExtensionOIDs(entry.getExtensions())
    }

}