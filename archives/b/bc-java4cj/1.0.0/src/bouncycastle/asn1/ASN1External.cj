// ASN1External.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1External
// 模块: bouncycastle::asn1

use bouncycastle::util::Exceptions
use bouncycastle::util::Objects
use std::io

class ASN1External {

    static public func getInstance(obj: Any): ASN1External {
    if (obj == null || obj instanceof ASN1External)        {
            return (ASN1External) {
        obj
    }
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1External)
            {
                return (ASN1External)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return (ASN1External)TYPE.fromByteArray((byte[])obj);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct external from byte[]", e);
            }
        }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1External {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1External)
    }

    public func hashCode(): Int64 {
    return Objects.hashCode(this.directReference)            ^  Objects.hashCode(this.indirectReference)            ^  Objects.hashCode(this.dataValueDescriptor)            ^  this.encoding            ^  this.externalContent.hash()
    }

    public func getDataValueDescriptor(): ASN1Primitive {
    return dataValueDescriptor
    }

    public func getDirectReference(): ASN1ObjectIdentifier {
    return directReference
    }

    public func getEncoding(): Int64 {
    return encoding
    }

    public func getExternalContent(): ASN1Primitive {
    return externalContent
    }

    public func getIndirectReference(): ASN1Integer {
    return indirectReference
    }

    static public func checkEncoding(encoding: Int64): Int64 {
    if (encoding < 0 || encoding > 2)        {
            throw new IllegalArgumentException("invalid encoding value: " + encoding) {
    }
    return encoding
    }

    static public func checkExternalContent(tagNo: Int64, externalContent: ASN1Primitive): ASN1Primitive {
    match (tagNo)        {
        case 1:
            return ASN1OctetString.TYPE.checkedCast(externalContent);
        case 2:
            return ASN1BitString.TYPE.checkedCast(externalContent) {
    }
    }

    static public func getObjFromSequence(sequence: ASN1Sequence, index: Int64): ASN1Primitive {
    if (sequence.size <= index)        {
            throw new IllegalArgumentException("too few objects in input sequence") {
    }
    return sequence.getObjectAt(index).toASN1Primitive()
    }

}