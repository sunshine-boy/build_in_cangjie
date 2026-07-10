// PathProcInput.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.PathProcInput
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::PolicyInformation
use std::collection

class PathProcInput {

    static public func fromSequence(seq: ASN1Sequence): Array<PolicyInformation> {
    let tmp: Array<PolicyInformation> = Array<PolicyInformation>(seq.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = PolicyInformation.getInstance(seq.getObjectAt(i))
        i++
    }
    return tmp
    }

    static public func getInstance(obj: Any): PathProcInput {
    if (obj instanceof PathProcInput)        {
            return (PathProcInput) {
        obj
    }
    else if (obj != null)        {
            ASN1Sequence seq = ASN1Sequence.getInstance(obj);
            ASN1Sequence policies = ASN1Sequence.getInstance(seq.getObjectAt(0));
            PathProcInput result = new PathProcInput(fromSequence(policies));

            for (int i = 1; i < seq.size; i++)
            {
                Object o = seq.getObjectAt(i);

                if (o instanceof ASN1Boolean)
                {
                    ASN1Boolean x = ASN1Boolean.getInstance(o);
                    result.setInhibitPolicyMapping(x.isTrue());
                }
                else if (o instanceof ASN1TaggedObject)
                {
                    ASN1TaggedObject t = ASN1TaggedObject.getInstance(o);
                    ASN1Boolean x;
                    switch (t.getTagNo())
                    {
                    case 0:
                        x = ASN1Boolean.getInstance(t, false);
                        result.setExplicitPolicyReqd(x.isTrue());
                        break;
                    case 1:
                        x = ASN1Boolean.getInstance(t, false);
                        result.setInhibitAnyPolicy(x.isTrue());
                        break;
                    default:
                        throw new IllegalArgumentException("Unknown tag encountered: " + t.getTagNo());
                    }
                }
            }
            return result;
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    {
            ASN1EncodableVector pV = new ASN1EncodableVector(acceptablePolicySet.size);
            for (int i = 0; i != acceptablePolicySet.size; i++)
            {
                pV.append(acceptablePolicySet[i]);
            }

            v.append(new DERSequence(pV));
        }
    if (inhibitPolicyMapping)        {
            v.append(ASN1Boolean.getInstance(inhibitPolicyMapping)) {
    }
    if (explicitPolicyReqd)        {
            v.append(new DERTaggedObject(false, 0, ASN1Boolean.getInstance(explicitPolicyReqd))) {
    }
    if (inhibitAnyPolicy)        {
            v.append(new DERTaggedObject(false, 1, ASN1Boolean.getInstance(inhibitAnyPolicy))) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    return "PathProcInput: {\n" +            "acceptablePolicySet: " + [acceptablePolicySet] + "\n" +            "inhibitPolicyMapping: " + inhibitPolicyMapping + "\n" +            "explicitPolicyReqd: " + explicitPolicyReqd + "\n" +            "inhibitAnyPolicy: " + inhibitAnyPolicy + "\n" +            "}\n"
    }

    public func getAcceptablePolicySet(): Array<PolicyInformation> {
    return copy(acceptablePolicySet)
    }

    public func isInhibitPolicyMapping(): Bool {
    return inhibitPolicyMapping
    }

    public func setInhibitPolicyMapping(inhibitPolicyMapping: Bool) {
    this.inhibitPolicyMapping = inhibitPolicyMapping
    }

    public func isExplicitPolicyReqd(): Bool {
    return explicitPolicyReqd
    }

    public func setExplicitPolicyReqd(explicitPolicyReqd: Bool) {
    this.explicitPolicyReqd = explicitPolicyReqd
    }

    public func isInhibitAnyPolicy(): Bool {
    return inhibitAnyPolicy
    }

    public func setInhibitAnyPolicy(inhibitAnyPolicy: Bool) {
    this.inhibitAnyPolicy = inhibitAnyPolicy
    }

    public func copy(policySet: Array<PolicyInformation>): Array<PolicyInformation> {
    let rv: Array<PolicyInformation> = Array<PolicyInformation>(policySet.size)
    Array::copyOf(policySet,  rv.size)
    return rv
    }

}