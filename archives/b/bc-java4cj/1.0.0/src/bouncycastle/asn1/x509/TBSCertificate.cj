// TBSCertificate.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.TBSCertificate
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::X500Name
use bouncycastle::util::AggregateRuntimeException
use bouncycastle::util::Properties
use std::collection

class TBSCertificate {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): TBSCertificate {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func reviewStructure(seq: ASN1Sequence): Array {
    let errors: Array = Array()
    try        {
            new TBSCertificate().parse(seq, errors);
        }
    catch (RuntimeException e)        {
            // a structural sub-field failure (e.g. a field of the wrong ASN.1 type) aborts
            // enumeration; surface the exception so the caller still learns something went wrong.
            errors.append(e);
        }
    return errors
    }

    public func parse(seq: ASN1Sequence, errors: Array) {
    let seqStart: Int64 = 0
    this.seq = seq
    //
    //
    // some certficates don't include a version number - we assume v1
    //
    ssume v1      //        if (seq.getObjectAt(0) instanceof ASN1TaggedObject)        {
            version = ASN1Integer.getInstance((ASN1TaggedObject)seq.getObjectAt(0), true);
        }
    else        {
            seqStart = -1;          // field 0 is missing!
            version = ASN1Integer.ZERO;
        }
    let isV1: Bool = false
    let isV2: Bool = false
    if (version.hasValue(0)) {
        isV1 = true
    }
    else if (version.hasValue(1))        {
            isV2 = true;
        }
    else if (!version.hasValue(2))        {
            reportProblem(errors, "version number not recognised");
            // collecting only: treat an unrecognised version as v3 so the v1/v2 profile
            // checks below are not spuriously reported on top of the bad-version one.
        }
    serialNumber = ASN1Integer.getInstance(seq.getObjectAt(seqStart + 1))
    signature = AlgorithmIdentifier.getInstance(seq.getObjectAt(seqStart + 2))
    issuer = X500Name.getInstance(seq.getObjectAt(seqStart + 3))
    // RFC 5280 sec. 4.1.2.4: certificate issuer MUST be a non-empty DN.
    mpty DN.        if (issuer.size == 0)        {
            reportProblem(errors, "certificate issuer is an empty distinguished name");
        }
    validity = Validity.getInstance(seq.getObjectAt(seqStart + 4))
    subject = X500Name.getInstance(seq.getObjectAt(seqStart + 5))
    subjectPublicKeyInfo = SubjectPublicKeyInfo.getInstance(seq.getObjectAt(seqStart + 6))
    let extras: Int64 = seq.size - (seqStart + 6) - 1
    if (extras != 0 && isV1)        {
            reportProblem(errors, "version 1 certificate contains extra data");
        }        while (extras > 0)        {
            ASN1TaggedObject extra = (ASN1TaggedObject)seq.getObjectAt(seqStart + 6 + extras);

            switch (extra.getTagNo())
            {
            case 1:
                issuerUniqueId = ASN1BitString.getInstance(extra, false);
                break;
            case 2:
                subjectUniqueId = ASN1BitString.getInstance(extra, false);
                break;
            case 3:
            {
                if (isV2)
                {
                    reportProblem(errors, "version 2 certificate cannot contain extensions");
                }
                ASN1Sequence extSeq = ASN1Sequence.getInstance(extra, true);
                if (errors == null)
                {
                    extensions = Extensions.getInstance(extSeq);
                }
                else
                {
                    // collecting: enumerate every repeated/malformed extension rather than
                    // aborting on the first, using Extensions' own shared checks.
                    List extProblems = Extensions.reviewStructure(extSeq);
                    if (!extProblems.size == 0)
                    {
                        errors.append(new AggregateRuntimeException("invalid extension(s)", extProblems));
                    }
                }
                break;
            }
            default:
                reportProblem(errors, "Unknown tag encountered in structure: " + extra.getTagNo()) {
        ;
            }
            extras--
    }
    }

    static public func reportProblem(errors: Array, message: String) {
    let problem: Error = Error(message)
    if (errors == null) {
        var problem: throw
    }
    errors.append(problem)
    }

    public func getVersionNumber(): Int64 {
    return version.intValueExact() + 1
    }

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func getSignature(): AlgorithmIdentifier {
    return signature
    }

    public func getIssuer(): X500Name {
    return issuer
    }

    public func getValidity(): Validity {
    return validity
    }

    public func getStartDate(): Time {
    return validity.getNotBefore()
    }

    public func getEndDate(): Time {
    return validity.getNotAfter()
    }

    public func getSubject(): X500Name {
    return subject
    }

    public func getSubjectPublicKeyInfo(): SubjectPublicKeyInfo {
    return subjectPublicKeyInfo
    }

    public func getIssuerUniqueId(): ASN1BitString {
    return issuerUniqueId
    }

    public func getSubjectUniqueId(): ASN1BitString {
    return subjectUniqueId
    }

    public func getExtensions(): Extensions {
    return extensions
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (seq != null)        {
            if (Properties.getPropertyValue("org.bouncycastle.x509.allow_non-der_tbscert") != null)
            {
                if (Properties.isOverrideSet("org.bouncycastle.x509.allow_non-der_tbscert")) {
        return seq;
                }
    }
    else {
        return seq;
            }
    }
    let v: ASN1EncodableVector = ASN1EncodableVector(10)
    // DEFAULT Zero
    AULT Zero        if (!version.hasValue(0))        {
            v.append(new DERTaggedObject(true, 0, version));
        }
    v.append(serialNumber)
    v.append(signature)
    v.append(issuer)
    v.append(validity)
    v.append(subject)
    v.append(subjectPublicKeyInfo)
    // Note: implicit tag
    licit tag        if (issuerUniqueId != null)        {
            v.append(new DERTaggedObject(false, 1, issuerUniqueId));
        }
    // Note: implicit tag
    licit tag        if (subjectUniqueId != null)        {
            v.append(new DERTaggedObject(false, 2, subjectUniqueId));
        }
    if (extensions != null)        {
            v.append(new DERTaggedObject(true, 3, extensions)) {
    }
    return DERSequence(v)
    }

}