// SingleResp.cj — 自动翻译
// 源: org.bouncycastle.cert.ocsp.SingleResp
// 模块: bouncycastle::cert::ocsp

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ocsp::CertStatus
use bouncycastle::asn1::ocsp::RevokedInfo
use bouncycastle::asn1::ocsp::SingleResponse
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use std::collection

class SingleResp {

    public func getCertID(): CertificateID {
    return new CertificateID(resp.getCertID())
    }

    public func getCertStatus(): CertificateStatus {
    let s: CertStatus = resp.getCertStatus()
    if (s.getTagNo() == 0) {
        return null;            // good
    }
    else if (s.getTagNo() == 1)        {
            return new RevokedStatus(RevokedInfo.getInstance(s.getStatus()));
        }
    return UnknownStatus()
    }

    public func getThisUpdate(): Date {
    return OCSPUtils.extractDate(resp.getThisUpdate())
    }

    public func getNextUpdate(): Date {
    if (resp.getNextUpdate() == null) {
        return null
    }
    return OCSPUtils.extractDate(resp.getNextUpdate())
    }

    public func hasExtensions(): Bool {
    return extensions != null
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    if (extensions != null)        {
            return extensions.getExtension(oid) {
    }
    return null
    }

    public func getExtensionOIDs(): Array {
    return OCSPUtils.getExtensionOIDs(extensions)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return OCSPUtils.getCriticalExtensionOIDs(extensions)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return OCSPUtils.getNonCriticalExtensionOIDs(extensions)
    }

}