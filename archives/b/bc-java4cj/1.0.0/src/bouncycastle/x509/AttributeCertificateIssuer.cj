// AttributeCertificateIssuer.cj — 自动翻译
// 源: org.bouncycastle.x509.AttributeCertificateIssuer
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::x509::AttCertIssuer
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::V2Form
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use bouncycastle::jce::cert::CertSelector
use bouncycastle::util::Selector
use std::collection
use std::io
use std::security

class for {

    public func getNames(): Array<Any> {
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
                try
                {
                    l.append(new X509Principal(((ASN1Encodable)names[i].getName()).toASN1Primitive().getEncoded()));
                }
                catch (IOException e)
                {
                    throw new RuntimeException("badly formed Name object") {
            ;
                }
        }
        i++
    }
    return l.toArray(new Object[l.size])
    }

    public func getPrincipals(): Array<Principal> {
    let p: Array<Any> = this.getNames()
    let l: Array = Array()
    var i = 0
    while (i != p.size) {
        if (p[i] instanceof Principal)            {
                l.add(p[i]) {
        }
        i++
    }
    return (l.toArray(new Principal[l.size]) as Array<Principal>)
    }

    public func matchesDN(subject: X509Principal, targets: GeneralNames): Bool {
    let names: Array<GeneralName> = targets.getNames()
    var i = 0
    while (i != names.size) {
        let gn: GeneralName = names[i]
        if (gn.getTagNo() == GeneralName.directoryName)            {
                try
                {
                    if (new X509Principal(((ASN1Encodable)gn.name).toASN1Primitive().getEncoded()).equals(subject))
                    {
                        return true;
                    }
                }
                catch (IOException e) {
            }
        }
        i++
    }
    return false
    }

    public func clone(): Any {
    return new AttributeCertificateIssuer(AttCertIssuer.getInstance(form))
    }

    public func match(cert: Certificate): Bool {
    if (!(cert instanceof X509Certificate)) {
        return false
    }
    let x509Cert: X509Certificate = (cert as X509Certificate)
    try        {
            if (form instanceof V2Form)
            {
                V2Form issuer = (V2Form)form;
                if (issuer.getBaseCertificateID() != null)
                {
                    return issuer.getBaseCertificateID().getSerial().getValue().equals(x509Cert.getSerialNumber())
                        && matchesDN(PrincipalUtil.getIssuerX509Principal(x509Cert), issuer.getBaseCertificateID().getIssuer());
                }
                
                GeneralNames name = issuer.getIssuerName();
                if (matchesDN(PrincipalUtil.getSubjectX509Principal(x509Cert), name))
                {
                    return true;
                }
            }
            else
            {
                GeneralNames name = (GeneralNames)form;
                if (matchesDN(PrincipalUtil.getSubjectX509Principal(x509Cert), name))
                {
                    return true;
                }
            }
        }
    catch (CertificateEncodingException e)        {
            return false;
        }
    return false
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

}