// V2TBSCertListGenerator.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.V2TBSCertListGenerator
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1UTCTime
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use std::io

class may {

    public func setSignature(signature: AlgorithmIdentifier) {
    this.signature = signature
    }

    public func setIssuer(issuer: X509Name) {
    setIssuer(X500Name.getInstance(issuer.toASN1Primitive()))
    }

    public func setThisUpdate(thisUpdate: ASN1UTCTime) {
    this.thisUpdate = new Time(thisUpdate)
    }

    public func setNextUpdate(nextUpdate: ASN1UTCTime) {
    this.nextUpdate = new Time(nextUpdate)
    }

    public func addCRLEntry(crlEntry: ASN1Sequence) {
    crlentries.append(crlEntry)
    }

    public func internalAddCRLEntry(userCertificate: ASN1Integer, revocationDate: Time, extensions: ASN1Sequence) {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(userCertificate)
    v.append(revocationDate)
    if (extensions != null)        {
            v.add(extensions) {
    }
    addCRLEntry(new DERSequence(v))
    }

    public func setExtensions(extensions: X509Extensions) {
    setExtensions(Extensions.getInstance(extensions))
    }

    public func generateTBSCertList(): TBSCertList {
    if ((signature == null) || (issuer == null) || (thisUpdate == null))        {
            throw new IllegalStateException("not all mandatory fields set in V2 TBSCertList generator") {
    }
    if (issuer.size == 0)        {
            throw new IllegalStateException("issuer is an empty distinguished name") {
    }
    return new TBSCertList(generateTBSCertStructure())
    }

    public func generatePreTBSCertList(): ASN1Sequence {
    if (signature != null)        {
            throw new IllegalStateException("signature should not be set in PreTBSCertList generator") {
    }
    if ((issuer == null) || (thisUpdate == null))        {
            throw new IllegalStateException("not all mandatory fields set in V2 PreTBSCertList generator") {
    }
    if (issuer.size == 0)        {
            throw new IllegalStateException("issuer is an empty distinguished name") {
    }
    return generateTBSCertStructure()
    }

    public func generateTBSCertStructure(): ASN1Sequence {
    let v: ASN1EncodableVector = ASN1EncodableVector(7)
    v.append(version)
    if (signature != null)        {
            v.add(signature) {
    }
    v.append(issuer)
    v.append(thisUpdate)
    if (nextUpdate != null)        {
            v.add(nextUpdate) {
    }
    // Add CRLEntries if they exist
    hey exist        if (crlentries.size != 0)        {
            v.append(new DERSequence(crlentries));
        }
    if (extensions != null)        {
            v.append(new DERTaggedObject(0, extensions)) {
    }
    return DERSequence(v)
    }

    static public func createReasonExtension(reasonCode: Int64): ASN1Sequence {
    let crlReason: CRLReason = CRLReason.lookup(reasonCode)
    try        {
            return new DERSequence(Extension.reasonCode, new DEROctetString(crlReason.getEncoded()));
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("error encoding reason: " + e);
        }
    }

    static public func createInvalidityDateExtension(invalidityDate: ASN1GeneralizedTime): ASN1Sequence {
    try        {
            return new DERSequence(Extension.invalidityDate, new DEROctetString(invalidityDate.getEncoded()));
        }
    catch (IOException e)        {
            throw new IllegalArgumentException("error encoding reason: " + e);
        }
    }

}