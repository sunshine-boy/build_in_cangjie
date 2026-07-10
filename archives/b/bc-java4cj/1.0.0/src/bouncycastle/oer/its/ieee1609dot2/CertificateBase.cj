// CertificateBase.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.CertificateBase
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::oer::OEROptional
use bouncycastle::oer::its::ItsUtils
use bouncycastle::oer::its::etsi103097::EtsiTs103097Certificate
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::UINT8

class CertificateBase {

    static public func getInstance(o: Any): CertificateBase {
    if (o instanceof CertificateBase)        {
            return (CertificateBase) {
        o
    }
    if (o != null)        {
            return new CertificateBase(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getVersion(): UINT8 {
    return version
    }

    public func getType(): CertificateType {
    return type
    }

    public func getIssuer(): IssuerIdentifier {
    return issuer
    }

    public func getToBeSigned(): ToBeSignedCertificate {
    return toBeSigned
    }

    public func getSignature(): Signature {
    return signature
    }

    public func toASN1Primitive(): ASN1Primitive {
    // *   version Uint8(3),
         *         type CertificateType,
         *         issuer IssuerIdentifier,
         *         toBeSigned ToBeSignedCertificate,
         *         signature Signature OPTIONAL
    // return ItsUtils.toSequence(            version,            type,            issuer,            toBeSigned,            OEROptional.getInstance(signature));
    }

    public func setVersion(version: UINT8): Builder {
    this.version = version
    return this
    }

    public func setType(type: CertificateType): Builder {
    this.type = type
    return this
    }

    public func setIssuer(issuer: IssuerIdentifier): Builder {
    this.issuer = issuer
    return this
    }

    public func setToBeSigned(toBeSigned: ToBeSignedCertificate): Builder {
    this.toBeSigned = toBeSigned
    return this
    }

    public func setSignature(signature: Signature): Builder {
    this.signature = signature
    return this
    }

    public func createCertificate(): Certificate {
    return Certificate(version, type, issuer, toBeSigned, signature)
    }

    public func createExplicitCertificate(): ExplicitCertificate {
    return ExplicitCertificate(version, issuer, toBeSigned, signature)
    }

    public func createImplicitCertificate(): ImplicitCertificate {
    return ImplicitCertificate(version, issuer, toBeSigned, signature)
    }

    public func createCertificateBase(): CertificateBase {
    return CertificateBase(version, type, issuer, toBeSigned, signature)
    }

    public func createEtsiTs103097Certificate(): CertificateBase {
    return EtsiTs103097Certificate(version, issuer, toBeSigned, signature)
    }

}