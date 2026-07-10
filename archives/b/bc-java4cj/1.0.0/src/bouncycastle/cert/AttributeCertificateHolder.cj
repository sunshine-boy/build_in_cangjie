// AttributeCertificateHolder.cj — 自动翻译
// 源: org.bouncycastle.cert.AttributeCertificateHolder
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::Holder
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::asn1::x509::ObjectDigestInfo
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::util::Arrays
use bouncycastle::util::Selector
use std::collection
use std::io
use std::math

class AttributeCertificateHolder {

    public func getDigestedObjectType(): Int64 {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getDigestedObjectType().intValueExact() {
    }
    return -1
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getDigestAlgorithm() {
    }
    return null
    }

    public func getObjectDigest(): Array<Int8> {
    if (holder.getObjectDigestInfo() != null)        {
            return holder.getObjectDigestInfo().getObjectDigest().getBytes() {
    }
    return null
    }

    public func getOtherObjectTypeID(): ASN1ObjectIdentifier {
    if (holder.getObjectDigestInfo() != null)        {
            new ASN1ObjectIdentifier(holder.getObjectDigestInfo().getOtherObjectTypeID().getId()) {
    }
    return null
    }

    public func generateGeneralNames(principal: X500Name): GeneralNames {
    return new GeneralNames(new GeneralName(principal))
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

    public func getPrincipals(names: Array<GeneralName>): Array<X500Name> {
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

    public func getEntityNames(): Array<X500Name> {
    if (holder.getEntityName() != null)        {
            return getPrincipals(holder.getEntityName().getNames()) {
    }
    return null
    }

    public func getIssuer(): Array<X500Name> {
    if (holder.getBaseCertificateID() != null)        {
            return getPrincipals(holder.getBaseCertificateID().getIssuer().getNames()) {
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
    return new AttributeCertificateHolder((ASN1Sequence)holder.toASN1Primitive())
    }

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509CertificateHolder)) {
        return false
    }
    let x509Cert: X509CertificateHolder = (obj as X509CertificateHolder)
    if (holder.getBaseCertificateID() != null)        {
            return holder.getBaseCertificateID().getSerial().hasValue(x509Cert.getSerialNumber())
                && matchesDN(x509Cert.getIssuer(), holder.getBaseCertificateID().getIssuer()) {
    }
    if (holder.getEntityName() != null)        {
            if (matchesDN(x509Cert.getSubject(),
                holder.getEntityName())) {
        return true;
            }
    }
    if (holder.getObjectDigestInfo() != null)        {
            try
            {
                DigestCalculator digCalc = digestCalculatorProvider[holder.getObjectDigestInfo(].getDigestAlgorithm());
                OutputStream     digOut = digCalc.getOutputStream();

                switch (getDigestedObjectType())
                {
                case ObjectDigestInfo.publicKey:
                    // TODO: DSA Dss-parms
                    digOut.write(x509Cert.getSubjectPublicKeyInfo().getEncoded());
                    break;
                case ObjectDigestInfo.publicKeyCert:
                    digOut.write(x509Cert.getEncoded());
                    break;
                }

                digOut.close();

                if (Arrays.areEqual(digCalc.getDigest(), getObjectDigest()))
                {
                    return true;
                }
            }
            catch (Exception e) {
        return false;
            }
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

    static public func setDigestCalculatorProvider(digCalcProvider: DigestCalculatorProvider) {
    digestCalculatorProvider = digCalcProvider
    }

}