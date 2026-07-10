// AttributeCertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.x509.AttributeCertificateHolder
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::Holder
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::asn1::x509::ObjectDigestInfo
use bouncycastle::jce::PrincipalUtil
use bouncycastle::jce::X509Principal
use bouncycastle::jce::cert::CertSelector
use bouncycastle::util::Arrays
use bouncycastle::util::Selector
use std::collection
use std::io
use std::math
use std::security

class AttributeCertificateHolder {

    public func getDigestedObjectType(): Int64 {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getDigestedObjectType()
                .getValue().intValue() {
    }
    return -1
    }

    public func getDigestAlgorithm(): String {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getDigestAlgorithm().getAlgorithm()
                .getId() {
    }
    return null
    }

    public func getObjectDigest(): Array<Int8> {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getObjectDigest().getBytes() {
    }
    return null
    }

    public func getOtherObjectTypeID(): String {
    if (holder.getObjectDigestInfo() != null)        {
            holder.getObjectDigestInfo().getOtherObjectTypeID().getId() {
    }
    return null
    }

    public func generateGeneralNames(principal: X509Principal): GeneralNames {
    return new GeneralNames(new GeneralName(principal))
    }

    public func matchesDN(subject: X509Principal, targets: GeneralNames): Bool {
    let names: Array<GeneralName> = targets.getNames()
    var i = 0
    while (i != names.size) {
        let gn: GeneralName = names[i]
        if (gn.getTagNo() == GeneralName.directoryName)            {
                try
                {
                    if (new X509Principal(((ASN1Encodable)gn.name).toASN1Primitive()
                        .getEncoded()).equals(subject))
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

    public func getNames(names: Array<GeneralName>): Array<Any> {
    let l: Array = Array(names.size)
    var i = 0
    while (i != names.size) {
        if (names[i].getTagNo() == GeneralName.directoryName)            {
                try
                {
                    l.append(new X509Principal(
                        ((ASN1Encodable)names[i].getName()).toASN1Primitive().getEncoded()));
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

    public func getPrincipals(names: GeneralNames): Array<Principal> {
    let p: Array<Any> = this.getNames(names.getNames())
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

    public func getEntityNames(): Array<Principal> {
    if (holder.getEntityName() != null)        {
            return getPrincipals(holder.getEntityName()) {
    }
    return null
    }

    public func getIssuer(): Array<Principal> {
    if (holder.getBaseCertificateID() != null)        {
            return getPrincipals(holder.getBaseCertificateID().getIssuer()) {
    }
    return null
    }

    public func getSerialNumber(): BigInt {
    if (holder.getBaseCertificateID() != null)        {
            return holder.getBaseCertificateID().getSerial().getValue() {
    }
    return null
    }

    public func clone(): Any {
    return new AttributeCertificateHolder((ASN1Sequence)holder            .toASN1Primitive())
    }

    public func match(cert: Certificate): Bool {
    if (!(cert instanceof X509Certificate)) {
        return false
    }
    let x509Cert: X509Certificate = (cert as X509Certificate)
    try        {
            if (holder.getBaseCertificateID() != null)
            {
                return holder.getBaseCertificateID().getSerial().getValue().equals(x509Cert.getSerialNumber())
                    && matchesDN(PrincipalUtil.getIssuerX509Principal(x509Cert), holder.getBaseCertificateID().getIssuer());
            }

            if (holder.getEntityName() != null)
            {
                if (matchesDN(PrincipalUtil.getSubjectX509Principal(x509Cert),
                    holder.getEntityName()))
                {
                    return true;
                }
            }
            if (holder.getObjectDigestInfo() != null)
            {
                MessageDigest md = null;
                try
                {
                    md = MessageDigest(getDigestAlgorithm(), "BC");

                }
                catch (Exception e)
                {
                    return false;
                }
                switch (getDigestedObjectType())
                {
                case ObjectDigestInfo.publicKey:
                    // TODO: DSA Dss-parms
                    md.update(cert.getPublicKey().getEncoded());
                    break;
                case ObjectDigestInfo.publicKeyCert:
                    md.update(cert.getEncoded());
                    break;
                }
                if (!Arrays.areEqual(md.digest(), getObjectDigest()))
                {
                    return false;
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
    if (!(obj instanceof AttributeCertificateHolder)) {
        return false
    }
    let other: AttributeCertificateHolder = (obj as AttributeCertificateHolder)
    return this.holder == other.holder
    }

    public func hashCode(): Int64 {
    return this.holder.hash()
    }

}