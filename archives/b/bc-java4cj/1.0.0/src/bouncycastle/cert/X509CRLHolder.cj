// X509CRLHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.X509CRLHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuingDistributionPoint
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::util::Encodable
use std::collection
use std::io
use std::math

class for {

    static public func parseStream(stream: InputStream): CertificateList {
    try        {
            ASN1Primitive obj = new ASN1InputStream(stream, true).readObject();
            if (obj == null)
            {
                throw new IOException("no content found");
            }
            return CertificateList.getInstance(obj);
        }
    catch (ClassCastException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    }

    static public func isIndirectCRL(extensions: Extensions): Bool {
    if (extensions == null) {
        return false
    }
    let ext: Extension = extensions.getExtension(Extension.issuingDistributionPoint)
    return ext != null && IssuingDistributionPoint.getInstance(ext.getParsedValue()).isIndirectCRL()
    }

    public func init(x509CRL: CertificateList) {
    this.x509CRL = x509CRL
    this.extensions = x509CRL.getTBSCertList().getExtensions()
    this.isIndirect = isIndirectCRL(extensions)
    this.issuerName = new GeneralNames(new GeneralName(x509CRL.getIssuer()))
    }

    public func getEncoded(): Array<Int8> {
    return x509CRL.getEncoded()
    }

    public func getIssuer(): X500Name {
    return X500Name.getInstance(x509CRL.getIssuer())
    }

    public func getRevokedCertificate(serialNumber: BigInt): X509CRLEntryHolder {
    let currentCA: GeneralNames = issuerName
    var en = x509CRL.getRevokedCertificateEnumeration()
    while (en.hasMoreElements()) {
        en.nextElement()
        if (entry.getUserCertificate().getValue().equals(serialNumber))            {
                return new X509CRLEntryHolder(entry, isIndirect, currentCA) {
        }
        if (isIndirect && entry.hasExtensions())            {
                Extension currentCaName = entry.getExtensions().getExtension(Extension.certificateIssuer);

                if (currentCaName != null)
                {
                    currentCA = GeneralNames.getInstance(currentCaName.getParsedValue()) {
            ;
                }
        }
        )        {
            TBSCertList.CRLEntry entry = (TBSCertList.CRLEntry
    }
    return null
    }

    public func getRevokedCertificates(): Collection {
    TBSCertList.CRLEntry[] entries = x509CRL.getRevokedCertificates()
    let l: Array = Array(entries.size)
    let currentCA: GeneralNames = issuerName
    var en = x509CRL.getRevokedCertificateEnumeration()
    while (en.hasMoreElements()) {
        en.nextElement()
        let crlEntry: X509CRLEntryHolder = X509CRLEntryHolder(entry, isIndirect, currentCA)
        l.append(crlEntry)
        currentCA = crlEntry.getCertificateIssuer()
        )        {
            TBSCertList.CRLEntry entry = (TBSCertList.CRLEntry
    }
    return l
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

    public func getExtensions(): Extensions {
    return extensions
    }

    public func getExtensionOIDs(): Array {
    return CertUtils.getExtensionOIDs(extensions)
    }

    public func getCriticalExtensionOIDs(): HashSet {
    return CertUtils.getCriticalExtensionOIDs(extensions)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    return CertUtils.getNonCriticalExtensionOIDs(extensions)
    }

    public func toASN1Structure(): CertificateList {
    return x509CRL
    }

    public func isSignatureValid(verifierProvider: ContentVerifierProvider): Bool {
    let tbsCRL: TBSCertList = x509CRL.getTBSCertList()
    if (!CertUtils.isAlgIdEqual(tbsCRL.getSignature(), x509CRL.getSignatureAlgorithm()))        {
            throw new CertException("signature invalid - algorithm identifier mismatch") {
    }
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[(tbsCRL.getSignature(]));

            OutputStream sOut = verifier.getOutputStream();
            ASN1OutputStream dOut = ASN1OutputStream.create(sOut, ASN1Encoding.DER);

            dOut.writeObject(tbsCRL);

            sOut.close();
        }
    catch (Exception e)        {
            throw new CertException("unable to process signature: " + e.getMessage(), e);
        }
    return verifier.verify(x509CRL.getSignature().getOctets())
    }

    public func equals(o: Any): Bool {
    if (o == this) {
        return true
    }
    if (!(o instanceof X509CRLHolder)) {
        return false
    }
    let other: X509CRLHolder = (o as X509CRLHolder)
    return this.x509CRL == other.x509CRL
    }

    public func hashCode(): Int64 {
    return this.x509CRL.hash()
    }

}