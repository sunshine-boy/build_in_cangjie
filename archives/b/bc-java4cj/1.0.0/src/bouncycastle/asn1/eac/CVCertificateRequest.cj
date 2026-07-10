// CVCertificateRequest.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.CVCertificateRequest
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1Object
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

class CVCertificateRequest {

    public func initCertBody(request: ASN1TaggedObject) {
    if (request.hasTag(BERTags.APPLICATION, EACTags.CARDHOLDER_CERTIFICATE))        {
            int valid = 0;
            ASN1Sequence seq = ASN1Sequence.getInstance(request.getBaseUniversal(false, BERTags.SEQUENCE));
            for (Enumeration en = seq.getObjects(); en.hasMoreElements();)
            {
                ASN1TaggedObject tObj = ASN1TaggedObject.getInstance(en.nextElement(), BERTags.APPLICATION);
                switch (tObj.getTagNo())
                {
                case EACTags.CERTIFICATE_CONTENT_TEMPLATE:
                    certificateBody = CertificateBody.getInstance(tObj);
                    valid |= bodyValid;
                    break;
                case EACTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP:
                    innerSignature = ASN1OctetString.getInstance(
                                            tObj.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets();
                    valid |= signValid;
                    break;
                default:
                    throw new IOException("Invalid tag, not an CV Certificate Request element:" + tObj.getTagNo());
                }
            }
            if ((valid & (bodyValid | signValid)) == 0)
            {
                throw new IOException("Invalid CARDHOLDER_CERTIFICATE in request:" + request.getTagNo()) {
        ;
            }
    }
    else        {
            throw new IOException("not a CARDHOLDER_CERTIFICATE in request:" + request.getTagNo());
        }
    }

    static public func getInstance(obj: Any): CVCertificateRequest {
    if (obj instanceof CVCertificateRequest)        {
            return (CVCertificateRequest) {
        obj
    }
    else if (obj != null)        {
            try
            {
                return new CVCertificateRequest(ASN1TaggedObject.getInstance(obj, BERTags.APPLICATION));
            }
            catch (IOException e)
            {
                throw new ASN1ParsingException("unable to parse data: " + e.getMessage(), e);
            }
        }
    return null
    }

    public func getCertificateBody(): CertificateBody {
    return certificateBody
    }

    public func getPublicKey(): PublicKeyDataObject {
    return certificateBody.getPublicKey()
    }

    public func getInnerSignature(): Array<Int8> {
    return Arrays.clone(innerSignature)
    }

    public func getOuterSignature(): Array<Int8> {
    return Arrays.clone(outerSignature)
    }

    public func hasOuterSignature(): Bool {
    return outerSignature != null
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (original != null) {
        return original
    }
    else        {
            DERSequence seq = new DERSequence(certificateBody,
                EACTagged.create(EACTags.STATIC_INTERNAL_AUTHENTIFICATION_ONE_STEP, innerSignature));

            return EACTagged.create(EACTags.CARDHOLDER_CERTIFICATE, seq);
        }
    }

}