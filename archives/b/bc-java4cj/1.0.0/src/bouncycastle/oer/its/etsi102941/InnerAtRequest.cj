// InnerAtRequest.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.InnerAtRequest
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::EcSignature
use bouncycastle::oer::its::etsi102941::basetypes::PublicKeys
use bouncycastle::util::Arrays

class InnerAtRequest {

    static public func getInstance(o: Any): InnerAtRequest {
    if (o instanceof InnerAtRequest)        {
            return (InnerAtRequest) {
        o
    }
    if (o != null)        {
            return new InnerAtRequest(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getPublicKeys(): PublicKeys {
    return publicKeys
    }

    public func getHmacKey(): ASN1OctetString {
    return hmacKey
    }

    public func getSharedAtRequest(): SharedAtRequest {
    return sharedAtRequest
    }

    public func getEcSignature(): EcSignature {
    return ecSignature
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{publicKeys, hmacKey, sharedAtRequest, ecSignature}
    )
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func setPublicKeys(publicKeys: PublicKeys): Builder {
    this.publicKeys = publicKeys
    return this
    }

    public func setHmacKey(hmacKey: ASN1OctetString): Builder {
    this.hmacKey = hmacKey
    return this
    }

    public func setSharedAtRequest(sharedAtRequest: SharedAtRequest): Builder {
    this.sharedAtRequest = sharedAtRequest
    return this
    }

    public func setEcSignature(ecSignature: EcSignature): Builder {
    this.ecSignature = ecSignature
    return this
    }

    public func createInnerAtRequest(): InnerAtRequest {
    return InnerAtRequest(publicKeys, hmacKey, sharedAtRequest, ecSignature)
    }

}