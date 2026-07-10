// ObjectStore.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.ObjectStore
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence

class ObjectStore {

    static public func getInstance(o: Any): ObjectStore {
    if (o instanceof ObjectStore)        {
            return (ObjectStore) {
        o
    }
    else if (o != null)        {
            return new ObjectStore(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getIntegrityCheck(): ObjectStoreIntegrityCheck {
    return integrityCheck
    }

    public func getStoreData(): ASN1Encodable {
    return storeData
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(storeData, integrityCheck)
    }

}