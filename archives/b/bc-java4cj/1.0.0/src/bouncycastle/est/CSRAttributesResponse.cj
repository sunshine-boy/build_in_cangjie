// CSRAttributesResponse.cj — 自动翻译
// 源: org.bouncycastle.est.CSRAttributesResponse
// 模块: bouncycastle::est

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::est::AttrOrOID
use bouncycastle::asn1::est::CsrAttrs
use bouncycastle::util::Encodable
use std::collection
use std::io

class around {

    static public func parseBytes(responseEncoding: Array<Int8>): CsrAttrs {
    try        {
            return CsrAttrs.getInstance(ASN1Primitive.fromByteArray(responseEncoding));
        }
    catch (Exception e)        {
            throw new ESTException("malformed data: " + e.getMessage(), e);
        }
    }

    public func hasRequirement(requirementOid: ASN1ObjectIdentifier): Bool {
    return index.containsKey(requirementOid)
    }

    public func isAttribute(requirementOid: ASN1ObjectIdentifier): Bool {
    if (index.containsKey(requirementOid))        {
            return !(((AttrOrOID)index[requirementOid]).isOid()) {
    }
    return false
    }

    public func isEmpty(): Bool {
    return csrAttrs.size == 0
    }

    public func getRequirements(): Collection<ASN1ObjectIdentifier> {
    return index.keys
    }

    public func getEncoded(): Array<Int8> {
    return csrAttrs.getEncoded()
    }

}