// EtsiTs102941Data.cj — 自动翻译
// 源: org.bouncycastle.oer.its.etsi102941.EtsiTs102941Data
// 模块: bouncycastle::oer::its::etsi102941

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::its::etsi102941::basetypes::Version
use bouncycastle::oer::its::ieee1609dot2::Opaque

class EtsiTs102941Data {

    static public func getInstance(o: Any): EtsiTs102941Data {
    if (o instanceof EtsiTs102941Data)        {
            return (EtsiTs102941Data) {
        o
    }
    if (o != null)        {
            if (o instanceof Opaque)
            {
                return new EtsiTs102941Data(ASN1Sequence.getInstance(((Opaque)o).getContent()));
            }
            return new EtsiTs102941Data(ASN1Sequence.getInstance(o)) {
    }
    return null
    }

    public func getVersion(): Version {
    return version
    }

    public func getContent(): EtsiTs102941DataContent {
    return content
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERSequence(version, content)
    }

}