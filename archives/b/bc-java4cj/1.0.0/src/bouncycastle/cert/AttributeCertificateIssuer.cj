// AttributeCertificateIssuer.cj — 自动翻译
// 源: org.bouncycastle.cert.AttributeCertificateIssuer
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AttCertIssuer
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::V2Form
use bouncycastle::util::Selector
use std::collection

class for {

    public func getNames(): Array<X500Name> {
    var name: GeneralNames
    if (form instanceof V2Form)        {
            name = ((V2Form)form).getIssuerName() {
    }
    else        {
            name = (GeneralNames)form;
        }
    let names: Array<GeneralName> = name.getNames()
    let l: Array = Array(names.size)
    var i = 0
    while (i != names.size) {
        if (names[i].getTagNo() == GeneralName.directoryName)            {
                l.append(X500Name.getInstance(names[i].getName())) {
        }
        i++
    }
    return (l.toArray(new X500Name[l.size]) as Array<X500Name>)
    }

    public func matchesDN(subject: X500Name, targets: GeneralNames): Bool {
    let names: Array<GeneralName> = targets.getNames()
    var i = 0
    while (i != names.size) {
        let gn: GeneralName = names[i]
        if (gn.getTagNo() == GeneralName.directoryName)            {
                if (X500Name.getInstance(gn.name).equals(subject)) {
            return true;
                }
        }
        i++
    }
    return false
    }

    public func clone(): Any {
    return new AttributeCertificateIssuer(AttCertIssuer.getInstance(form))
    }

    public func equals(obj: Any): Bool {
    if (obj == this) {
        return true
    }
    if (!(obj instanceof AttributeCertificateIssuer)) {
        return false
    }
    let other: AttributeCertificateIssuer = (obj as AttributeCertificateIssuer)
    return this.form == other.form
    }

    public func hashCode(): Int64 {
    return this.form.hash()
    }

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509CertificateHolder)) {
        return false
    }
    let x509Cert: X509CertificateHolder = (obj as X509CertificateHolder)
    if (form instanceof V2Form)        {
            V2Form issuer = (V2Form)form;
            if (issuer.getBaseCertificateID() != null)
            {
                return issuer.getBaseCertificateID().getSerial().hasValue(x509Cert.getSerialNumber())
                    && matchesDN(x509Cert.getIssuer(), issuer.getBaseCertificateID().getIssuer());
            }

            GeneralNames name = issuer.getIssuerName();
            if (matchesDN(x509Cert.getSubject(), name)) {
        return true;
            }
    }
    else        {
            GeneralNames name = (GeneralNames)form;
            if (matchesDN(x509Cert.getSubject(), name))
            {
                return true;
            }
        }
    return false
    }

}