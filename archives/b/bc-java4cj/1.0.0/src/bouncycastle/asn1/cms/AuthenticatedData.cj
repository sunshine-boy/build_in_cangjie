// AuthenticatedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.AuthenticatedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class AuthenticatedData {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AuthenticatedData {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getOriginatorInfo(): OriginatorInfo {
    return originatorInfo
    }

    public func getRecipientInfos(): ASN1Set {
    return recipientInfos
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlgorithm
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    return digestAlgorithm
    }

    public func getEncapsulatedContentInfo(): ContentInfo {
    return encapsulatedContentInfo
    }

    public func getAuthAttrs(): ASN1Set {
    return authAttrs
    }

    public func getMac(): ASN1OctetString {
    return mac
    }

    public func getUnauthAttrs(): ASN1Set {
    return unauthAttrs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    v.append(version)
    if (originatorInfo != null)        {
            v.append(new DERTaggedObject(false, 0, originatorInfo)) {
    }
    v.append(recipientInfos)
    v.append(macAlgorithm)
    if (digestAlgorithm != null)        {
            v.append(new DERTaggedObject(false, 1, digestAlgorithm)) {
    }
    v.append(encapsulatedContentInfo)
    if (authAttrs != null)        {
            v.append(new DERTaggedObject(false, 2, authAttrs)) {
    }
    v.append(mac)
    if (unauthAttrs != null)        {
            v.append(new DERTaggedObject(false, 3, unauthAttrs)) {
    }
    if (!encapsulatedContentInfo.isDefiniteLength()            || recipientInfos instanceof BERSet || unauthAttrs instanceof BERSet)        {
            return new BERSequence(v) {
    }
    else        {
            return new DLSequence(v);
        }
    }

    static public func calculateVersion(origInfo: OriginatorInfo): Int64 {
    // * IF (originatorInfo is present) AND
         *    ((any certificates with a type of other are present) OR
         *    (any crls with a type of other are present))
         * THEN version is 3
         * ELSE
         *    IF ((originatorInfo is present) AND
         *       (any version 2 attribute certificates are present))
         *    THEN version is 1
         *    ELSE version is 0
    // if (origInfo != null)        {
            ASN1Set crls = origInfo.getCRLs();
            if (crls != null)
            {
                for (int i = 0, count = crls.size(); i < count; ++i)
                {
                    ASN1Encodable element = crls.getObjectAt(i);
                    if (element instanceof ASN1TaggedObject)
                    {
                        ASN1TaggedObject tagged = (ASN1TaggedObject)element;

                        // RevocationInfoChoice.other
                        if (tagged.hasContextTag(1))
                        {
                            return 3;
                        }
                    }
                }
            }

            ASN1Set certs = origInfo.getCertificates();
            if (certs != null)
            {
                boolean anyV2AttrCerts = false;

                for (int i = 0, count = certs.size(); i < count; ++i)
                {
                    ASN1Encodable element = certs.getObjectAt(i);
                    if (element instanceof ASN1TaggedObject)
                    {
                        ASN1TaggedObject tagged = (ASN1TaggedObject)element;

                        // CertificateChoices.other
                        if (tagged.hasContextTag(3))
                        {
                            return 3;
                        }

                        // CertificateChoices.v2AttrCert
                        anyV2AttrCerts = anyV2AttrCerts || tagged.hasContextTag(2);
                    }
                }

                if (anyV2AttrCerts)
                {
                    return 1;
                }
            }
        }
    return 0
    }

}