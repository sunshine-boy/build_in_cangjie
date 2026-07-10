// PKIBody.cj — 自动翻译
// 源: org.bouncycastle.asn1.cmp.PKIBody
// 模块: bouncycastle::asn1::cmp

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::crmf::CertReqMessages
use bouncycastle::asn1::pkcs::CertificationRequest
use bouncycastle::util::Exceptions

class PKIBody {

    static public func getInstance(o: Any): PKIBody {
    if (o == null || o instanceof PKIBody)        {
            return (PKIBody) {
        o
    }
    if (o instanceof ASN1TaggedObject)        {
            return new PKIBody((ASN1TaggedObject)o) {
    }
    throw new IllegalArgumentException("Invalid object: " + o.type.getName())
    }

    static public func getBodyForType(type: Int64, o: ASN1Encodable): ASN1Encodable {
    try        {
            switch (type)
            {
            case TYPE_INIT_REQ:
                return CertReqMessages.getInstance(o);
            case TYPE_INIT_REP:
                return CertRepMessage.getInstance(o);
            case TYPE_CERT_REQ:
                return CertReqMessages.getInstance(o);
            case TYPE_CERT_REP:
                return CertRepMessage.getInstance(o);
            case TYPE_P10_CERT_REQ:
                return CertificationRequest.getInstance(o);
            case TYPE_POPO_CHALL:
                return POPODecKeyChallContent.getInstance(o);
            case TYPE_POPO_REP:
                return POPODecKeyRespContent.getInstance(o);
            case TYPE_KEY_UPDATE_REQ:
                return CertReqMessages.getInstance(o);
            case TYPE_KEY_UPDATE_REP:
                return CertRepMessage.getInstance(o);
            case TYPE_KEY_RECOVERY_REQ:
                return CertReqMessages.getInstance(o);
            case TYPE_KEY_RECOVERY_REP:
                return KeyRecRepContent.getInstance(o);
            case TYPE_REVOCATION_REQ:
                return RevReqContent.getInstance(o);
            case TYPE_REVOCATION_REP:
                return RevRepContent.getInstance(o);
            case TYPE_CROSS_CERT_REQ:
                return CertReqMessages.getInstance(o);
            case TYPE_CROSS_CERT_REP:
                return CertRepMessage.getInstance(o);
            case TYPE_CA_KEY_UPDATE_ANN:
                return CAKeyUpdAnnContent.getInstance(o);
            case TYPE_CERT_ANN:
                return CMPCertificate.getInstance(o);
            case TYPE_REVOCATION_ANN:
                return RevAnnContent.getInstance(o);
            case TYPE_CRL_ANN:
                return CRLAnnContent.getInstance(o);
            case TYPE_CONFIRM:
                return PKIConfirmContent.getInstance(o);
            case TYPE_NESTED:
                return PKIMessages.getInstance(o);
            case TYPE_GEN_MSG:
                return GenMsgContent.getInstance(o);
            case TYPE_GEN_REP:
                return GenRepContent.getInstance(o);
            case TYPE_ERROR:
                return ErrorMsgContent.getInstance(o);
            case TYPE_CERT_CONFIRM:
                return CertConfirmContent.getInstance(o);
            case TYPE_POLL_REQ:
                return PollReqContent.getInstance(o);
            case TYPE_POLL_REP:
                return PollRepContent.getInstance(o);
            default:
                throw new IllegalArgumentException("unknown tag number: " + type);
            }
        }
    catch (ClassCastException e)        {
            throw new IllegalArgumentException("body type of " + type + " has incorrect type got: " + o.type);
        }
    catch (IllegalArgumentException e)        {
            throw new IllegalArgumentException("body type of " + type + " has incorrect type got: " + o.type);
        }
    }

    public func getType(): Int64 {
    return tagNo
    }

    public func getContent(): ASN1Encodable {
    return body
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(true, tagNo, body)
    }

}