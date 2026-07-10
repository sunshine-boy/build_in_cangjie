// ASN1RelativeOID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1RelativeOID
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Properties
use std::collection
use std::io
use std::math

class ASN1RelativeOID {

    static public func fromContents(contents: Array<Int8>): ASN1RelativeOID {
    if (contents == null)        {
            throw new NullPointerException("'contents' cannot be null") {
    }
    return createPrimitive(contents, true)
    }

    static public func getInstance(obj: Any): ASN1RelativeOID {
    if (obj == null || obj instanceof ASN1RelativeOID)        {
            return (ASN1RelativeOID) {
        obj
    }
    if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1RelativeOID)
            {
                return (ASN1RelativeOID) {
        primitive;
            }
    }
    else if (obj instanceof byte[])        {
            byte[] enc = (byte[])obj;
            try
            {
                return (ASN1RelativeOID)TYPE.fromByteArray(enc);
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct relative OID from byte[]", e);
            }
        }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): ASN1RelativeOID {
    return (TYPE.getTagged(taggedObject, declaredExplicit) as ASN1RelativeOID)
    }

    static public func tryFromID(identifier: String): ASN1RelativeOID {
    if (identifier == null)        {
            throw new NullPointerException("'identifier' cannot be null") {
    }
    if (identifier.size <= MAX_IDENTIFIER_LENGTH && isValidIdentifier(identifier, 0))        {
            byte[] contents = parseIdentifier(identifier);
            if (contents.size <= MAX_CONTENTS_LENGTH)
            {
                return new ASN1RelativeOID(contents, identifier) {
        ;
            }
    }
    return null
    }

    public func branch(branchID: String): ASN1RelativeOID {
    checkIdentifier(branchID)
    var contents: Array<Int8>
    if (branchID.size <= 2)        {
            checkContentsLength(this.contents.size + 1);
            int subID = branchID[0] - '0';
            if (branchID.size == 2)
            {
                subID *= 10;
                subID += branchID[1] - '0';
            }

            contents = Arrays.append(this.contents, (byte)subID) {
    }
    else        {
            byte[] branchContents = parseIdentifier(branchID);
            checkContentsLength(this.contents.size + branchContents.size);

            contents = Arrays.concatenate(this.contents, branchContents);
        }
    let rootID: String = getId()
    let identifier: String = rootID + "." + branchID
    return ASN1RelativeOID(contents, identifier)
    }

    public func getId(): String {
    if (identifier == null)        {
            identifier = parseContents(contents) {
    }
    return identifier
    }

    public func hashCode(): Int64 {
    return Arrays.hashCode(contents)
    }

    public func toString(): String {
    return getId()
    }

    static public func checkContentsLength(contentsLength: Int64): Int64 {
    if (contentsLength > MAX_CONTENTS_LENGTH)        {
            throw new IllegalArgumentException("exceeded relative OID contents length limit") {
    }
    return contentsLength
    }

    static public func createPrimitive(contents: Array<Int8>, clone: Bool): ASN1RelativeOID {
    return createPrimitive(contents, checkContentsLength(contents.size), clone)
    }

}