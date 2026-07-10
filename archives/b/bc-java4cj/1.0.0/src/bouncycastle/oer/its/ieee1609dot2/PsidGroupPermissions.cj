// PsidGroupPermissions.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.PsidGroupPermissions
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::oer::OEROptional
use std::math

class PsidGroupPermissions {

    static public func getInstance(src: Any): PsidGroupPermissions {
    if (src instanceof PsidGroupPermissions)        {
            return (PsidGroupPermissions) {
        src
    }
    else if (src != null)        {
            return new PsidGroupPermissions(ASN1Sequence.getInstance(src));
        }
    return null
    }

    static public func builder(): Builder {
    return Builder()
    }

    public func getSubjectPermissions(): SubjectPermissions {
    return subjectPermissions
    }

    public func getMinChainLength(): ASN1Integer {
    return minChainLength
    }

    public func getEeType(): EndEntityType {
    return eeType
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(new ASN1Encodable[]{
            subjectPermissions,
            OEROptional.getInstance(minChainLength),
            OEROptional.getInstance(chainLengthRange),
            OEROptional.getInstance(eeType)
        }
    )
    }

    public func getChainLengthRange(): ASN1Integer {
    return chainLengthRange
    }

    public func setSubjectPermissions(subjectPermissions: SubjectPermissions): Builder {
    this.subjectPermissions = subjectPermissions
    return this
    }

    public func setMinChainLength(minChainLength: BigInt): Builder {
    this.minChainLength = new ASN1Integer(minChainLength)
    return this
    }

    public func setChainLengthRange(chainLengthRange: ASN1Integer): Builder {
    this.chainLengthRange = chainLengthRange
    return this
    }

    public func setEeType(eeType: EndEntityType): Builder {
    this.eeType = eeType
    return this
    }

    public func createPsidGroupPermissions(): PsidGroupPermissions {
    return PsidGroupPermissions(subjectPermissions, minChainLength, chainLengthRange, eeType)
    }

}