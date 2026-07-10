// EnvelopedData.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.EnvelopedData
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERSequence
use bouncycastle::asn1::BERSet
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DLSequence

class EnvelopedData {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): EnvelopedData {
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

    public func getEncryptedContentInfo(): EncryptedContentInfo {
    return encryptedContentInfo
    }

    public func getUnprotectedAttrs(): ASN1Set {
    return unprotectedAttrs
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(version)
    if (originatorInfo != null)        {
            v.append(new DERTaggedObject(false, 0, originatorInfo)) {
    }
    v.append(recipientInfos)
    v.append(encryptedContentInfo)
    if (unprotectedAttrs != null)        {
            v.append(new DERTaggedObject(false, 1, unprotectedAttrs)) {
    }
    if (encryptedContentInfo.toASN1Primitive() instanceof BERSequence            || recipientInfos instanceof BERSet || unprotectedAttrs instanceof BERSet)        {
            return new BERSequence(v) {
    }
    else        {
            return new DLSequence(v);
        }
    }

    static public func calculateVersion(originatorInfo: OriginatorInfo, recipientInfos: ASN1Set, unprotectedAttrs: ASN1Set): Int64 {
    // * IF (originatorInfo is present) AND
         *    ((any certificates with a type of other are present) OR
         *    (any crls with a type of other are present))
         * THEN version is 4
         * ELSE
         *    IF ((originatorInfo is present) AND
         *       (any version 2 attribute certificates are present)) OR
         *       (any RecipientInfo structures include pwri) OR
         *       (any RecipientInfo structures include ori)
         *    THEN version is 3
         *    ELSE
         *       IF (originatorInfo is absent) AND
         *          (unprotectedAttrs is absent) AND
         *          (all RecipientInfo structures are version 0)
         *       THEN version is 0
         *       ELSE version is 2
    // if (originatorInfo != null)        {
            ASN1Set crls = originatorInfo.getCRLs();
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
                            return 4;
                        }
                    }
                }
            }

            ASN1Set certs = originatorInfo.getCertificates();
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
                            return 4;
                        }

                        // CertificateChoices.v2AttrCert
                        anyV2AttrCerts = anyV2AttrCerts || tagged.hasContextTag(2);
                    }
                }

                if (anyV2AttrCerts)
                {
                    return 3;
                }
            }
        }
    let allV0Recipients: Bool = true
    for (i in 0..count) {
        let recipientInfo: RecipientInfo = RecipientInfo.getInstance(recipientInfos.getObjectAt(i))
        // (any RecipientInfo structures include pwri) OR
        // (any RecipientInfo structures include ori)
        lude pwri) ORinclude ori)            if (recipientInfo.isPasswordOrOther())            {
                return 3;
            }
        // (all RecipientInfo structures are version 0)
        // -- 'kari.version' is always 3
        // -- 'kekri.version' is always 4
        // -- 'pwri' and 'ori' have already been excluded
        re version 0) is always 3 is always 4een excluded            allV0Recipients = allV0Recipients && recipientInfo.isKeyTransV0()
    }
    if (originatorInfo == null && unprotectedAttrs == null && allV0Recipients) {
        return 0
    }
    return 2
    }

}