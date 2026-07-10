// CVCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.CVCertificate
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1ParsingException
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::collection
use std::io

class CVCertificate {

    public func setPrivateData(appSpe: ASN1TaggedObject) {
    valid = 0
    if (appSpe.hasTag(BERTags.APPLICATION, EACTags.CARDHOLDER_CERTIFICATE))        {
            ASN1Sequence content = ASN1Sequence.getInstance(appSpe.getBaseUniversal(false, BERTags.SEQUENCE));
            Enumeration en = content.getObjects();
            while (en.hasMoreElements())
            {
                Object obj = en.nextElement();
                if (obj instanceof ASN1TaggedObject)
                {
                    ASN1TaggedObject aSpe = ASN1TaggedObject.getInstance(obj, BERTags.APPLICATION);
                    switch (aSpe.getTagNo())
                    {
                    case EACTags.CERTIFICATE_CONTENT_TEMPLATE:
                        certificateBody = CertificateBody.getInstance(aSpe);
                        valid |= bodyValid;
                        break;
                    case EACTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP:
                        signature = ASN1OctetString.getInstance(aSpe.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets();
                        valid |= signValid;
                        break;
                    default:
                        throw new IOException("Invalid tag, not an Iso7816CertificateStructure :" + aSpe.getTagNo());
                    }
                }
                else
                {
                    throw new IOException("Invalid Object, not an Iso7816CertificateStructure") {
        ;
                }
            }
    }
    else        {
            throw new IOException("not a CARDHOLDER_CERTIFICATE :" + appSpe.getTagNo());
        }
    if (valid != (signValid | bodyValid))        {
            throw new IOException("invalid CARDHOLDER_CERTIFICATE :" + appSpe.getTagNo()) {
    }
    }

    public func initFrom(aIS: ASN1InputStream) {
    var obj: ASN1Primitive
    while ((obj = aIS.readObject()) != null)        {
            if (obj instanceof ASN1TaggedObject)
            {
                setPrivateData((ASN1TaggedObject)obj);
            }
            else
            {
                throw new IOException("Invalid Input Stream for creating an Iso7816CertificateStructure") {
        }
    }
    }

    static public func getInstance(obj: Any): CVCertificate {
    if (obj instanceof CVCertificate)        {
            return (CVCertificate) {
        obj
    }
    else if (obj != null)        {
            try
            {
                return new CVCertificate(ASN1TaggedObject.getInstance(obj, BERTags.APPLICATION));
            }
            catch (IOException e)
            {
                throw new ASN1ParsingException("unable to parse data: " + e.getMessage(), e);
            }
        }
    return null
    }

    public func getSignature(): Array<Int8> {
    return Arrays.clone(signature)
    }

    public func getBody(): CertificateBody {
    return certificateBody
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: DERSequence = new DERSequence(certificateBody,            EACTagged.create(EACTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP, signature))
    return EACTagged.create(EACTags.CARDHOLDER_CERTIFICATE, seq)
    }

    public func getHolderAuthorization(): ASN1ObjectIdentifier {
    let cha: CertificateHolderAuthorization = certificateBody.getCertificateHolderAuthorization()
    return cha.getOid()
    }

    public func getEffectiveDate(): PackedDate {
    return certificateBody.getCertificateEffectiveDate()
    }

    public func getCertificateType(): Int64 {
    return this.certificateBody.getCertificateType()
    }

    public func getExpirationDate(): PackedDate {
    return certificateBody.getCertificateExpirationDate()
    }

    public func getRole(): Int64 {
    let cha: CertificateHolderAuthorization = certificateBody.getCertificateHolderAuthorization()
    return cha.getAccessRights()
    }

    public func getAuthorityReference(): CertificationAuthorityReference {
    return certificateBody.getCertificationAuthorityReference()
    }

    public func getHolderReference(): CertificateHolderReference {
    return certificateBody.getCertificateHolderReference()
    }

    public func getHolderAuthorizationRole(): Int64 {
    let rights: Int64 = certificateBody.getCertificateHolderAuthorization().getAccessRights()
    return rights & 0xC0
    }

    public func getHolderAuthorizationRights(): Flags {
    return new Flags(certificateBody.getCertificateHolderAuthorization().getAccessRights() & 0x1F)
    }

}