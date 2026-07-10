// CertificateBody.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.CertificateBody
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSequence
use std::io

class CertificateBody {

    public func setIso7816CertificateBody(appSpe: ASN1TaggedObject) {
    var content: ASN1Sequence
    if (appSpe.hasTag(BERTags.APPLICATION, EACTags.CERTIFICATE_CONTENT_TEMPLATE))        {
            content = ASN1Sequence.getInstance(appSpe.getBaseUniversal(false, BERTags.SEQUENCE)) {
    }
    else        {
            throw new IOException("Bad tag : not an iso7816 CERTIFICATE_CONTENT_TEMPLATE");
        }
    for (i in 0..count) {
        let aSpe: ASN1TaggedObject = ASN1TaggedObject.getInstance(content.getObjectAt(i), BERTags.APPLICATION)
        match (aSpe.getTagNo())            {
            case EACTags.INTERCHANGE_PROFILE:
                setCertificateProfileIdentifier(aSpe);
                break;
            case EACTags.ISSUER_IDENTIFICATION_NUMBER:
                setCertificationAuthorityReference(aSpe);
                break;
            case EACTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE:
                setPublicKey(PublicKeyDataObject.getInstance(aSpe.getBaseUniversal(false, BERTags.SEQUENCE)));
                break;
            case EACTags.CARDHOLDER_NAME:
                setCertificateHolderReference(aSpe);
                break;
            case EACTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE:
                setCertificateHolderAuthorization(new CertificateHolderAuthorization(aSpe));
                break;
            case EACTags.APPLICATION_EFFECTIVE_DATE:
                setCertificateEffectiveDate(aSpe);
                break;
            case EACTags.APPLICATION_EXPIRATION_DATE:
                setCertificateExpirationDate(aSpe);
                break;
            default:
                certificateType = 0;
                throw new IOException("Not a valid iso7816 ASN1TaggedObject tag " + aSpe.getTagNo()) {
        }
    }
    }

    public func profileToASN1Object(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(7)
    v.append(certificateProfileIdentifier)
    v.append(certificationAuthorityReference)
    v.append(EACTagged.create(EACTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE, publicKey))
    v.append(certificateHolderReference)
    v.append(certificateHolderAuthorization)
    v.append(certificateEffectiveDate)
    v.append(certificateExpirationDate)
    return EACTagged.create(EACTags.CERTIFICATE_CONTENT_TEMPLATE, new DERSequence(v))
    }

    public func setCertificateProfileIdentifier(certificateProfileIdentifier: ASN1TaggedObject) {
    if (certificateProfileIdentifier.hasTag(BERTags.APPLICATION, EACTags.INTERCHANGE_PROFILE)) {
        this.certificateProfileIdentifier = certificateProfileIdentifier;
            certificateType |= CPI
    }
    else        {
            throw new IllegalArgumentException("Not an Iso7816Tags.INTERCHANGE_PROFILE tag :" + certificateProfileIdentifier.getTagNo());
        }
    }

    public func setCertificateHolderReference(certificateHolderReference: ASN1TaggedObject) {
    if (certificateHolderReference.hasTag(BERTags.APPLICATION, EACTags.CARDHOLDER_NAME)) {
        this.certificateHolderReference = certificateHolderReference;
            certificateType |= CHR
    }
    else        {
            throw new IllegalArgumentException("Not an Iso7816Tags.CARDHOLDER_NAME tag");
        }
    }

    public func setCertificationAuthorityReference(certificationAuthorityReference: ASN1TaggedObject) {
    if (certificationAuthorityReference.hasTag(BERTags.APPLICATION, EACTags.ISSUER_IDENTIFICATION_NUMBER)) {
        this.certificationAuthorityReference = certificationAuthorityReference;
            certificateType |= CAR
    }
    else        {
            throw new IllegalArgumentException("Not an Iso7816Tags.ISSUER_IDENTIFICATION_NUMBER tag");
        }
    }

    public func setPublicKey(publicKey: PublicKeyDataObject) {
    this.publicKey = PublicKeyDataObject.getInstance(publicKey)
    this.certificateType |= PK
    }

    public func requestToASN1Object(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(certificateProfileIdentifier)
    if (certificationAuthorityReference != null)        {
            v.add(certificationAuthorityReference) {
    }
    v.append(EACTagged.create(EACTags.CARDHOLDER_PUBLIC_KEY_TEMPLATE, publicKey))
    v.append(certificateHolderReference)
    return EACTagged.create(EACTags.CERTIFICATE_CONTENT_TEMPLATE, new DERSequence(v))
    }

    public func toASN1Primitive(): ASN1Primitive {
    try        {
            if ((certificateType & ~profileType_r) == profileType_m)
            {
                return profileToASN1Object();
            }
            if ((certificateType & ~requestType_r) == requestType_m)
            {
                return requestToASN1Object();
            }
        }
    catch (IOException e)        {
        }
    return null
    }

    public func getCertificateType(): Int64 {
    return certificateType
    }

    static public func getInstance(obj: Any): CertificateBody {
    if (obj instanceof CertificateBody)        {
            return (CertificateBody) {
        obj
    }
    else if (obj != null)        {
            return new CertificateBody(ASN1TaggedObject.getInstance(obj, BERTags.APPLICATION));
        }
    return null
    }

    public func getCertificateEffectiveDate(): PackedDate {
    if ((this.certificateType & CertificateBody.CEfD) ==            CertificateBody.CEfD)        {
            return new PackedDate(
                ASN1OctetString.getInstance(certificateEffectiveDate.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets()) {
    }
    return null
    }

    public func setCertificateEffectiveDate(ced: ASN1TaggedObject) {
    if (ced.hasTag(BERTags.APPLICATION, EACTags.APPLICATION_EFFECTIVE_DATE)) {
        this.certificateEffectiveDate = ced;
            certificateType |= CEfD
    }
    else        {
            throw new IllegalArgumentException("Not an Iso7816Tags.APPLICATION_EFFECTIVE_DATE tag :" + ced.getTagNo());
        }
    }

    public func getCertificateExpirationDate(): PackedDate {
    if ((this.certificateType & CertificateBody.CExD) ==            CertificateBody.CExD)        {
            return new PackedDate(
                ASN1OctetString.getInstance(certificateExpirationDate.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets()) {
    }
    throw IOException("certificate Expiration Date not set")
    }

    public func setCertificateExpirationDate(ced: ASN1TaggedObject) {
    if (ced.hasTag(BERTags.APPLICATION, EACTags.APPLICATION_EXPIRATION_DATE)) {
        this.certificateExpirationDate = ced;
            certificateType |= CExD
    }
    else        {
            throw new IllegalArgumentException("Not an Iso7816Tags.APPLICATION_EXPIRATION_DATE tag");
        }
    }

    public func getCertificateHolderAuthorization(): CertificateHolderAuthorization {
    if ((this.certificateType & CertificateBody.CHA) ==            CertificateBody.CHA) {
        return certificateHolderAuthorization
    }
    throw IOException("Certificate Holder Authorisation not set")
    }

    public func setCertificateHolderAuthorization(cha: CertificateHolderAuthorization) {
    this.certificateHolderAuthorization = cha
    certificateType |= CHA
    }

    public func getCertificateHolderReference(): CertificateHolderReference {
    return new CertificateHolderReference(            ASN1OctetString.getInstance(certificateHolderReference.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets())
    }

    public func getCertificateProfileIdentifier(): ASN1TaggedObject {
    return certificateProfileIdentifier
    }

    public func getCertificationAuthorityReference(): CertificationAuthorityReference {
    if ((this.certificateType & CertificateBody.CAR) ==            CertificateBody.CAR)        {
            return new CertificationAuthorityReference(
                ASN1OctetString.getInstance(certificationAuthorityReference.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets()) {
    }
    throw IOException("Certification authority reference not set")
    }

    public func getPublicKey(): PublicKeyDataObject {
    return publicKey
    }

}