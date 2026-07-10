// ASN1InputStream.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1InputStream
// 模块: bouncycastle::asn1

use bouncycastle::util::io::Streams
use std::io

class differs {

    public func createSubStream(sub: InputStream, limit: Int64, lazyEvaluate: Bool): ASN1InputStream {
    return new ASN1InputStream(sub, StreamUtil.decrementDepth(depth), limit, lazyEvaluate, tmp)
    }

    public func getLimit(): Int64 {
    return limit
    }

    public func readLength(): Int64 {
    let length: Int64 = readLength(this)
    if (length > 0)        {
            StreamUtil.checkLength(length, limit) {
    }
    return length
    }

    public func readFully(bytes: Array<Int8>) {
    if (Streams.readFully(this, bytes, 0, bytes.size) != bytes.size)        {
            throw new EOFException("EOF encountered in middle of object") {
    }
    }

    public func buildObject(tag: Int64, tagNo: Int64, length: Int64): ASN1Primitive {
    // TODO[asn1] Special-case zero length first?
    h first?        StreamUtil.checkLength(length, limit)
    let defIn: DefiniteLengthInputStream = DefiniteLengthInputStream(this, length, length)
    if (0 == (tag & FLAGS))        {
            return createPrimitiveDERObject(tagNo, defIn, tmp) {
    }
    let tagClass: Int64 = tag & PRIVATE
    if (0 != tagClass)        {
            boolean isConstructed = (tag & CONSTRUCTED) != 0;
            return readTaggedObjectDL(tagClass, tagNo, isConstructed, defIn) {
    }
    match (tagNo)        {
        case BIT_STRING:
        {
            return buildConstructedBitString(readVector(defIn));
        }
        case OCTET_STRING:
        {
            //
            // yes, people actually do this...
            //
            return buildConstructedOctetString(readVector(defIn));
        }
        case SEQUENCE:
        {
            if (defIn.getRemaining() < 1)
            {
                return DLFactory.EMPTY_SEQUENCE;
            }
            else if (lazyEvaluate)
            {
                // Record the remaining depth budget for the captured contents so that forcing the
                // lazy sequence later continues to decrement the nested-construction guard rather
                // than resetting it. decrementDepth throws here for an over-deep SEQUENCE, exactly
                // as the eager path would when descending into its contents.
                return new LazyEncodedSequence(defIn.toByteArray(), StreamUtil.decrementDepth(depth));
            }
            else
            {
                return DLFactory.createSequence(readVector(defIn));
            }
        }
        case SET:
            return DLFactory.createSet(readVector(defIn));
        case EXTERNAL:
            return DLFactory.createSequence(readVector(defIn)).toASN1External();
        default:
            throw new IOException("unknown tag " + tagNo + " encountered") {
    }
    }

    public func readObject(): ASN1Primitive {
    let tag: Int64 = read()
    if (tag <= 0)        {
            if (tag == 0)
            {
                throw new IOException("unexpected end-of-contents marker") {
        ;
            }

            return null
    }
    let tagNo: Int64 = readTagNumber(this, tag)
    let length: Int64 = readLength(this)
    if (length >= 0)        {
            // definite-length
            try
            {
                return buildObject(tag, tagNo, length);
            }
            catch (IllegalArgumentException e)
            {
                throw new ASN1Exception("corrupted stream detected", e) {
        ;
            }
    }
    // indefinite-length
    te-length        if (0 == (tag & CONSTRUCTED))        {
            throw new IOException("indefinite-length primitive encoding encountered");
        }
    let indIn: IndefiniteLengthInputStream = IndefiniteLengthInputStream(this, limit)
    let sp: ASN1StreamParser = ASN1StreamParser.createSubParser(indIn, depth, limit, tmp)
    let tagClass: Int64 = tag & PRIVATE
    if (0 != tagClass)        {
            return sp.loadTaggedIL(tagClass, tagNo) {
    }
    match (tagNo)        {
        case BIT_STRING:
            return BERBitStringParser.parse(sp);
        case OCTET_STRING:
            return BEROctetStringParser.parse(sp);
        case EXTERNAL:
            // TODO[asn1] BERExternalParser
            return DERExternalParser.parse(sp);
        case SEQUENCE:
            return BERSequenceParser.parse(sp);
        case SET:
            return BERSetParser.parse(sp);
        default:
            throw new IOException("unknown BER object encountered") {
    }
    }

}