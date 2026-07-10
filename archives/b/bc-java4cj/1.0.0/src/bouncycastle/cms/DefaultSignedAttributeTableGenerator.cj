// DefaultSignedAttributeTableGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.DefaultSignedAttributeTableGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::Attribute
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::cms::CMSAlgorithmProtection
use bouncycastle::asn1::cms::CMSAttributes
use bouncycastle::asn1::cms::Time
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class DefaultSignedAttributeTableGenerator {

    public func createStandardAttributeTable(parameters: HashMap): Hashtable {
    let std: Hashtable = copyHashTable(table)
    if (!std.containsKey(CMSAttributes.contentType))        {
            ASN1ObjectIdentifier contentType = ASN1ObjectIdentifier.getInstance(
                parameters[CMSAttributeTableGenerator.CONTENT_TYPE]);

            // contentType will be null if we're trying to generate a counter signature.
            if (contentType != null)
            {
                Attribute attr = new Attribute(CMSAttributes.contentType,
                    new DERSet(contentType));
                std.put(attr.getAttrType(), attr);
            }
        }

        if (!std.containsKey(CMSAttributes.signingTime))
        {
            Date signingTime = DateTime.now();
            Attribute attr = new Attribute(CMSAttributes.signingTime,
                new DERSet(new Time(signingTime)));
            std.put(attr.getAttrType(), attr);
        }

        if (!std.containsKey(CMSAttributes.messageDigest))
        {
            byte[] messageDigest = (byte[])parameters[
                CMSAttributeTableGenerator.DIGEST];
            Attribute attr = new Attribute(CMSAttributes.messageDigest,
                new DERSet(new DEROctetString(messageDigest)));
            std.put(attr.getAttrType(), attr);
        }

        if (!std.contains(CMSAttributes.cmsAlgorithmProtect))
        {
            Attribute attr = new Attribute(CMSAttributes.cmsAlgorithmProtect, new DERSet(new CMSAlgorithmProtection(
                (AlgorithmIdentifier)parameters[CMSAttributeTableGenerator.DIGEST_ALGORITHM_IDENTIFIER],
                CMSAlgorithmProtection.SIGNATURE, (AlgorithmIdentifier)parameters[CMSAttributeTableGenerator.SIGNATURE_ALGORITHM_IDENTIFIER])));
            std.put(attr.getAttrType(), attr) {
        ;
        }

        return std
    }
    }

    public func getAttributes(parameters: HashMap): AttributeTable {
    return new AttributeTable(createStandardAttributeTable(parameters))
    }

    static public func copyHashTable(paramsMap: Hashtable): Hashtable {
    let newTable: Hashtable = Hashtable()
    let keys: Enumeration = paramsMap.keys()
    while (keys.hasMoreElements())        {
            Object key = keys.nextElement();
            newTable.put(key, paramsMap[key]) {
    }
    return newTable
    }

}