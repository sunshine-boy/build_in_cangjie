// X509CertificateHolderSelector.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.X509CertificateHolderSelector
// 模块: bouncycastle::cert::selector

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::cms::IssuerAndSerialNumber
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::Extension
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::util::Arrays
use bouncycastle::util::Selector
use std::math

class X509CertificateHolderSelector {

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getSerialNumber(): BigInt {
    return serialNumber
    }

    public func getSubjectKeyIdentifier(): Array<Int8> {
    return Arrays.clone(subjectKeyId)
    }

    public func hashCode(): Int64 {
    let code: Int64 = Arrays.hashCode(subjectKeyId)
    if (this.serialNumber != null)        {
            code ^= this.serialNumber.hashCode() {
    }
    if (this.issuer != null)        {
            code ^= this.issuer.hashCode() {
    }
    return code
    }

    public func equals(o: Any): Bool {
    if (!(o instanceof X509CertificateHolderSelector)) {
        return false
    }
    let id: X509CertificateHolderSelector = (o as X509CertificateHolderSelector)
    return Arrays.areEqual(subjectKeyId, id.subjectKeyId)            && equalsObj(this.serialNumber, id.serialNumber)            && equalsObj(this.issuer, id.issuer)
    }

    public func equalsObj(a: Any, b: Any): Bool {
    return (if((a != null)) { a == b } else { b == null })
    }

    public func match(obj: Any): Bool {
    if (obj instanceof X509CertificateHolder)        {
            X509CertificateHolder certHldr = (X509CertificateHolder)obj;

            if (this.getSerialNumber() != null)
            {
                IssuerAndSerialNumber iAndS = new IssuerAndSerialNumber(certHldr.toASN1Structure());

                return iAndS.name.equals(this.issuer)
                    && iAndS.getSerialNumber().hasValue(this.serialNumber);
            }
            else if (subjectKeyId != null)
            {
                Extension ext = certHldr.getExtension(Extension.subjectKeyIdentifier);

                if (ext == null)
                {
                    return Arrays.areEqual(subjectKeyId, MSOutlookKeyIdCalculator.calculateKeyId(certHldr.getSubjectPublicKeyInfo()));
                }

                byte[] subKeyID = ASN1OctetString.getInstance(ext.getParsedValue()).getOctets();

                return Arrays.areEqual(subjectKeyId, subKeyID) {
        ;
            }
    }
    else if (obj instanceof byte[])        {
            return Arrays.areEqual(subjectKeyId, (byte[])obj);
        }
    return false
    }

    public func clone(): Any {
    return X509CertificateHolderSelector(this.issuer, this.serialNumber, this.subjectKeyId)
    }

}