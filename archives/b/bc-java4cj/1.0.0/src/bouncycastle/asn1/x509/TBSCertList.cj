// TBSCertList.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.TBSCertList
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use std::collection

class TBSCertList {

    static public func getInstance(o: Any): CRLEntry {
    if (o instanceof CRLEntry)            {
                return ((CRLEntry)o) {
    }
    else if (o != null)            {
                return new CRLEntry(ASN1Sequence.getInstance(o));
            }
    return null
    }

    public func getUserCertificate(): ASN1Integer {
    return ASN1Integer.getInstance(seq.getObjectAt(0))
    }

    public func getRevocationDate(): Time {
    return Time.getInstance(seq.getObjectAt(1))
    }

    public func getExtensions(): Extensions {
    if (crlEntryExtensions == null && seq.size == 3)            {
                crlEntryExtensions = Extensions.getInstance(seq.getObjectAt(2)) {
    }
    return crlEntryExtensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    return seq
    }

    public func hasExtensions(): Bool {
    return seq.size == 3
    }

    public func hasMoreElements(): Bool {
    return en.hasMoreElements()
    }

    public func nextElement(): Any {
    return CRLEntry.getInstance(en.nextElement())
    }

    public func getVersionNumber(): Int64 {
    if (version == null) {
        return 1
    }
    return version.intValueExact() + 1
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getSignature(): AlgorithmIdentifier {
    return signature
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getThisUpdate(): Time {
    return thisUpdate
    }

    public func getNextUpdate(): Time {
    return nextUpdate
    }

    public func getRevokedCertificates(): Array<CRLEntry> {
    if (revokedCertificates == null) {
        return Array<CRLEntry>(0)
    }
    let entries: Array<CRLEntry> = Array<CRLEntry>(revokedCertificates.size)
    for (i in 0..entries.size) {
        entries[i] = CRLEntry.getInstance(revokedCertificates.getObjectAt(i))
    }
    return entries
    }

    public func getRevokedCertificateEnumeration(): Enumeration {
    if (revokedCertificates == null)        {
            return new EmptyEnumeration() {
    }
    return new RevokedCertificatesEnumeration(revokedCertificates.getObjects())
    }

}