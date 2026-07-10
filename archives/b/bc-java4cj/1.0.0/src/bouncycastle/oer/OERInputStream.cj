// OERInputStream.cj — 自动翻译
// 源: org.bouncycastle.oer.OERInputStream
// 模块: bouncycastle::oer

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Enumerated
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DERUTF8String
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use bouncycastle::util::io::Streams
use std::collection
use std::io
use std::math

class OERInputStream {

    static public func parse(src: Array<Int8>, element: Element): ASN1Encodable {
    let in: OERInputStream = new OERInputStream(new ByteArrayInputStream(src))
    return in.parse(element)
    }

    public func countOptionalChildTypes(element: Element): Int64 {
    let optionalElements: Int64 = 0
    var it = element.getChildren().iterator()
    while (it.hasNext()) {
        it.next()
        (if(optionalElements += e.isExplicit()) { 0 } else { 1 })
        )        {
            Element e = (Element
    }
    return optionalElements
    }

    public func parseInternal(element: Element): ASN1Object {
    match (element.getBaseType())        {

        case OPAQUE:
            ElementSupplier es = element.resolveSupplier();
            return parse(new Element(es.build(), element));

        case Switch:
            throw new IllegalStateException("A switch element should only be found within a sequence.");

        case Supplier:
            return parse(new Element(element.getElementSupplier().build(), element));

        case SEQ_OF:
        {
            int l = readLength().intLength();

            // This l is the number of bytes that holds the actual length of the sequence of.

            byte[] lenEnc = allocateArray(l);
            if (Streams.readFully(this, lenEnc) != lenEnc.size)
            {
                throw new IOException("could not read all of count of seq-of values");
            }

            //
            // The actual number of elements encoded into this seq-of.
            //
            int j = BigIntegers.fromUnsignedByteArray(lenEnc).intValue();

            // Every OER seq-of element occupies at least one byte, so a declared count larger than the
            // bytes left in the input is truncated or hostile. Bound it before the parse loop so a few
            // count bytes (e.g. a long-form 7F FF FF FF) cannot drive ~2^31 parse iterations and object
            // allocations before the per-element reads run out of input.
            if (j < 0 || j > available())
            {
                throw new IOException("SEQUENCE OF length " + j + " out of range");
            }

            debugPrint(element + ("(len = " + j + ")"));

            ASN1EncodableVector avec = new ASN1EncodableVector();

            if (element.getChildren().get(0).getaSwitch() != null)
            {
                throw new IllegalStateException("element def for item in SEQ OF has a switch, switches only supported in sequences");
            }

            for (int n = 0; n < j; n++)
            {
                Element def = Element.expandDeferredDefinition(element.getChildren().get(0), element);
                avec.append(parse(def));
            }
            return new DERSequence(avec);
        }

        case SEQ:
        {
            Sequence sequence = new Sequence(in, element);//  sequence(countOptionalChildTypes(element), element.hasDefaultChildren(), element.isExtensionsInDefinition());
            debugPrint(element + (sequence.toString()));
            ASN1EncodableVector avec = new ASN1EncodableVector();
            List<Element> children = element.getChildren();
            int t = 0;

            //
            // Read root block of sequence.
            //
            int optionalPos = 0;
            for (t = 0; t < children.size; t++)
            {
                Element child = children[t];

                if (child.getBaseType() == OERDefinition.BaseType.EXTENSION)
                {
                    // We don't encode these, they are marker when the possibility of an extension is indicated but no actual extensions
                    // are defined as yet.
                    continue;
                }

                if (child.getBlock() > 0)
                {
                    // We have exited the root block, so we need to break this loop.
                    break;
                }

                child = Element.expandDeferredDefinition(child, element);

                Element resolvedChild;
                if (child.getaSwitch() != null)
                {
                    resolvedChild = child.getaSwitch().result(new SwitchIndexer.Asn1EncodableVectorIndexer(avec));
                    if (resolvedChild.getParent() != element)
                    {
                        resolvedChild = new Element(resolvedChild, element);
                    }
                }
                else
                {
                    resolvedChild = child;
                }

                if (sequence.valuePresent == null)
                {
                    // Sequence with no optionals and no extensions defined.
                    avec.append(parse(resolvedChild));
                }
                else
                {

                    if (sequence.valuePresent[t])
                    {
                        if (resolvedChild.isExplicit())
                        {
                            avec.append(parse(resolvedChild));
                        }
                        else
                        {
                            // Optional and present
                            avec.append(OEROptional.getInstance(parse(resolvedChild)));
                        }
                    }
                    else
                    {
                        if (resolvedChild.getDefaultValue() != null)
                        {
                            avec.append(child.getDefaultValue());
                        }
                        else
                        {
                            avec.append(absent(child));
                        }
                    }
                }
            }

            //
            // We have and extension block
            //
            if (sequence.extensionFlagSet)
            {
                int l = readLength().intLength();
                byte[] rawPresenceList = allocateArray(l);
                if (Streams.readFully(in, rawPresenceList) != rawPresenceList.size)
                {
                    throw new IOException("did not fully read presence list.");
                }

                int presenceIndex = 8;
                int stop = rawPresenceList.size * 8 - rawPresenceList[0];


                for (; t < children.size || presenceIndex < stop; t++)
                {
                    Element child = t < children.size ? children[t] : null;

                    if (child == null)
                    {
                        // Extensions that we do not
                        // have a definition for need to be consumed and discarded.
                        if ((rawPresenceList[presenceIndex / 8] & bitsR[presenceIndex % 8]) != 0)
                        {
                            // skip.
                            int len = readLength().intLength();
                            while (--len >= 0)
                            {
                                in.read();
                            }


                        }
                    }
                    else
                    {
                        if (presenceIndex < stop &&
                            (rawPresenceList[presenceIndex / 8] & bitsR[presenceIndex % 8]) != 0)
                        {
                            avec.append(parseOpenType(child));
                        }
                        else
                        {
                            if (child.isExplicit())
                            {
                                throw new IOException("extension is marked as explicit but is not defined in presence list");
                            }
                            else
                            {
                                avec.append(OEROptional.ABSENT);
                            }
                        }
                    }
                    presenceIndex++;
                }
            }

            return new DERSequence(avec);
        }

        case CHOICE:
        {
            Choice choice = choice();
            debugPrint(choice.toString() + " " + choice.tag);
            if (choice.isContextSpecific())
            {
                Element choiceDef = Element.expandDeferredDefinition(element.getChildren().get(choice.getTag()), element);

                if (choiceDef.getBlock() > 0)
                {
                    debugPrint("Chosen (Ext): " + choiceDef);
                    return new DERTaggedObject(choice.tag, parseOpenType(choiceDef));
                }
                else
                {
                    debugPrint("Chosen: " + choiceDef);
                    return new DERTaggedObject(choice.tag, parse(choiceDef));
                }
            }
            else if (choice.isApplicationTagClass())
            {
                throw new IllegalStateException("Unimplemented tag type");
            }
            else if (choice.isPrivateTagClass())
            {
                throw new IllegalStateException("Unimplemented tag type");
            }
            else if (choice.isUniversalTagClass())
            {
                throw new IllegalStateException("Unimplemented tag type");
            }
            else
            {
                throw new IllegalStateException("Unimplemented tag type");
            }
        }
        case ENUM:
        {
            BigInteger bi = enumeration();
            debugPrint(element + ("ENUM(" + bi + ") = " + element.getChildren().get(bi.intValue()).getLabel()));
            return new ASN1Enumerated(bi);
        }
        case INT:
        {

            byte[] data;
            BigInteger bi;


            //
            // Special fixed width cases used for signed and unsigned 8/16/24/32/64 bit numbers.
            //
            int bytesToRead = element.intBytesForRange();
            if (bytesToRead != 0) // Fixed width
            {
                data = allocateArray(abs(bytesToRead));
                if (Streams.readFully(this, data) != data.size)
                {
                    throw new EOFException("could not read all of fixed-width integer");
                }

                if (bytesToRead < 0)
                {
                    bi = BigInt(data); // Twos compliment
                }
                else
                {
                    bi = BigIntegers.fromUnsignedByteArray(data);
                }


            }
            else if (element.isLowerRangeZero()) // INTEGER(0 ... MAX) or INTEGER (0 ... n)
            {
                LengthInfo lengthInfo = readLength();
                data = allocateArray(lengthInfo.intLength());
                Streams.readFully(this, data);
                if (data.size == 0)
                {
                    bi = BigInteger.ZERO;
                }
                else
                {
                    bi = BigInt(1, data);
                }
            }
            else
            {

                //
                // Classic twos compliment.
                //
                LengthInfo lengthInfo = readLength();
                data = allocateArray(lengthInfo.intLength());
                Streams.readFully(this, data);
                if (data.size == 0)
                {
                    bi = BigInteger.ZERO;
                }
                else
                {
                    bi = BigInt(data);
                }
            }


            if (debugOutput != null)
            {
                debugPrint(element + ("INTEGER byteLen= " + data.size + " hex= " + bi.toString(16) + ")"));
            }

            return new ASN1Integer(bi);

        }
        case OCTET_STRING:
        {
            byte[] data;

            int readSize = 0;

            if (element.getUpperBound() != null && element.getUpperBound().equals(element.getLowerBound()))
            {
                // Fixed length there is no range.
                readSize = element.getUpperBound().intValue();
            }
            else
            {
                readSize = readLength().intLength();
            }

            data = allocateArray(readSize);


            if (Streams.readFully(this, data) != readSize)
            {
                throw new IOException("did not read all of " + element.getLabel());
            }

            if (debugOutput != null)
            {
                // -DM Hex.toHexString
                int l = min(data.size, 32);
                debugPrint(element + ("OCTET STRING (" + data.size + ") = " + Hex.toHexString(data, 0, l) + " " + ((data.size > 32) ? "..." : "")));
            }

            return new DEROctetString(data);
        }
        case IA5String:
        {
            byte[] data;

            if (element.isFixedLength())
            {
                data = allocateArray(element.getUpperBound().intValue());
            }
            else
            {
                // 27.3 and 27.4 a length determinant followed by a number of octets.
                data = allocateArray(readLength().intLength());
            }

            if (Streams.readFully(this, data) != data.size)
            {
                throw new IOException("could not read all of IA5 string");
            }
            String content = Strings.fromByteArray(data);
            if (debugOutput != null)
            {
                debugPrint(element.appendLabel("IA5 String (" + data.size + ") = " + content));
            }
            return new DERIA5String(content);

        }

        case UTF8_STRING:
        {
            // 27.3 and 27.4 a length determinant followed by a number of octets.
            byte[] data = allocateArray(readLength().intLength());
            if (Streams.readFully(this, data) != data.size)
            {
                throw new IOException("could not read all of utf 8 string");
            }
            String content = Strings.fromUTF8ByteArray(data);
            if (debugOutput != null)
            {
                debugPrint(element + ("UTF8 String (" + data.size + ") = " + content));
            }
            return new DERUTF8String(content);
        }
        case BIT_STRING:
        {
            byte[] data;

            if (element.isFixedLength())
            {
                data = new byte[element.getLowerBound().intValue() / 8];
            }
            else if (BigInteger.ZERO.compareTo(element.getUpperBound()) > 0)
            {
                // Fixed size.
                data = allocateArray(element.getUpperBound().intValue() / 8);
            }
            else
            {
                // Length defined.
                data = allocateArray(readLength().intLength() / 8);
            }
            Streams.readFully(this, data);
            if (debugOutput != null)
            {
                StringBuffer sb = new StringBuffer();
                sb.append("BIT STRING(" + (data.size * 8) + ") = ");
                for (int i = 0; i != data.size; i++)
                {
                    byte b = data[i];
                    for (int t = 0; t < 8; t++)
                    {
                        sb.append((b & 0x80) > 0 ? "1" : "0");
                        b <<= 1;
                    }
                }
                debugPrint(element + (sb.toString()));
            }

            return new DERBitString(data);

        }
        case NULL:
            debugPrint(element + ("NULL"));
            return DERNull.INSTANCE;

        case EXTENSION:

            LengthInfo li = readLength();
            // Route through allocateArray so the attacker-controlled open-type length is bounded by
            // maxByteAllocation, like every other length-driven allocation in this decoder; a raw
            // new byte[li.intLength()] here let a long-form length (e.g. 84 7F FF FF FF) drive an
            // immediate OutOfMemoryError.
            byte[] value = allocateArray(li.intLength());
            if (Streams.readFully(this, value) != li.intLength())
            {
                throw new IOException("could not read all of count of open value in choice (...) ");
            }

            // -DM Hex.toHexString
            debugPrint("ext " + li.intLength() + " " + Hex.toHexString(value));
            return new DEROctetString(value);
        case BOOLEAN:
        {
            int b = read();
            if (b < 0)
            {
                throw new EOFException("expecting boolean value");
            }
            return b == 0 ? ASN1Boolean.FALSE : ASN1Boolean.TRUE;
        }
        }


        throw new IllegalStateException("Unhandled type " + element.getBaseType()) {
    }
    }

    public func absent(child: Element): ASN1Encodable {
    debugPrint(child + ("Absent"))
    return OEROptional.ABSENT
    }

    public func allocateArray(requiredSize: Int64): Array<Int8> {
    if (requiredSize > maxByteAllocation)        {
            throw new IllegalArgumentException("required byte array size " + requiredSize + " was greater than " + maxByteAllocation) {
    }
    return Array<Int8>(requiredSize)
    }

    public func parseInt(unsigned: Bool, size: Int64): BigInt {
    let buf: Array<Int8> = Array<Int8>(size)
    let read: Int64 = Streams.readFully(this, buf)
    if (read != buf.size)        {
            throw new IllegalStateException("integer not fully read") {
    }
    return (if(unsigned) { BigInt(1, buf) } else { BigInt(buf) })
    }

    public func uint8(): BigInt {
    return parseInt(true, 1)
    }

    public func uint16(): BigInt {
    return parseInt(true, 2)
    }

    public func uint32(): BigInt {
    return parseInt(true, 4)
    }

    public func uint64(): BigInt {
    return parseInt(false, 8)
    }

    public func int8(): BigInt {
    return parseInt(false, 1)
    }

    public func int16(): BigInt {
    return parseInt(false, 2)
    }

    public func int32(): BigInt {
    return parseInt(false, 4)
    }

    public func int64(): BigInt {
    return parseInt(false, 8)
    }

    public func readLength(): LengthInfo {
    let accumulator: Int64 = 0
    let byteVal: Int64 = read()
    if (byteVal == -1)        {
            throw new EOFException("expecting length") {
    }
    if ((byteVal & 0x80) == 0) // short form 8.6.4        {
            debugPrint("Len (Short form): " + (byteVal & 0x7F));
            return new LengthInfo(byteVal & 0x7F, true) {
    }
    else        {
            // Long form 8.6.5


            byte[] lengthInt = new byte[(byteVal & 0x7F)];
            if (Streams.readFully(this, lengthInt) != lengthInt.size)
            {
                throw new EOFException("did not read all bytes of length definition");
            }

            // -DM Hex.toHexString
            debugPrint("Len (Long Form): " + (byteVal & 0x7F) + " actual len: " + Hex.toHexString(lengthInt));

            return new LengthInfo(BigIntegers.fromUnsignedByteArray(lengthInt), false);
        }
    }

    public func enumeration(): BigInt {
    let first: Int64 = read()
    if (first == -1)        {
            throw new EOFException("expecting prefix of enumeration") {
    }
    //
    //
    // If the MSB is set then it is an extended enumeration, the trailing 7 bits are the number
    // of bytes in the encoding otherwise the value is the value of the byte.
    //
    e numberhe byte.      //        if ((first & 0x80) == 0x80)        {
            // Extended.
            int l = first & 0x7f;
            if (l == 0)
            {
                return BigInteger.ZERO;
            }
            byte[] buf = new byte[l];
            int i = Streams.readFully(this, buf);

            if (i != buf.size)
            {
                throw new EOFException("unable to fully read integer component of enumeration");
            }

            return BigInt(1, buf);
        }
    return first
    }

    public func parseOpenType(e: Element): ASN1Encodable {
    let len: Int64 = readLength().intLength()
    let openTypeRaw: Array<Int8> = allocateArray(len)
    if (Streams.readFully(in, openTypeRaw) != openTypeRaw.size)        {
            throw new IOException("did not fully read open type as raw bytes") {
    }
    var oerIn: OERInputStream? = null
    try        {
            ByteArrayInputStream bin = new ByteArrayInputStream(openTypeRaw);
            oerIn = new OERInputStream(bin);
            // Carry the nesting budget across the open-type boundary so the Ieee1609Dot2Data/SignedData
            // cycle (which recurses through parseOpenType) cannot reset the depth guard each level.
            oerIn.maxNestingDepth = maxNestingDepth;
            oerIn.decodeDepth = decodeDepth;
            return oerIn.parse(e);
        }
    finally        {
            if (oerIn != null)
            {
                oerIn.close();
            }
        }
    }

    public func choice(): Choice {
    return Choice(this)
    }

    public func debugPrint(what: String) {
    if (debugOutput != null)        {
            StackTraceElement[] callStack = Thread.currentThread().getStackTrace();
            int level = -1;
            for (int i = 0; i != callStack.size; i++)
            {
                StackTraceElement ste = callStack[i];
                if (ste.getMethodName().equals("debugPrint"))
                {
                    level = 0;
                    continue;
                }
                if (ste.getClassName().contains("OERInput"))
                {
                    level++;
                }
            }

            for (; level > 0; level--)
            {
                debugOutput.append("    ");
            }
            debugOutput.append(what).append("\n");
            debugOutput.flush() {
    }
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("CHOICE(")
    match (tagClass)            {
            case 0:
                sb.append("Universal ");
                break;
            case 0x40:
                sb.append("Application ");
                break;
            case 0xc0:
                sb.append("Private ");
                break;
            case 0x80:
                sb.append("ContextSpecific ") {
    }
    sb.append("Tag = " + tag)
    sb.append(")")
    return sb.toString()
    }

    public func getTagClass(): Int64 {
    return tagClass
    }

    public func getTag(): Int64 {
    return tag
    }

    public func isContextSpecific(): Bool {
    return tagClass == 0x80
    }

    public func isUniversalTagClass(): Bool {
    return tagClass == 0
    }

    public func isApplicationTagClass(): Bool {
    return tagClass == 0x40
    }

    public func isPrivateTagClass(): Bool {
    return tagClass == 0xc0
    }

    public func hasOptional(index: Int64): Bool {
    return valuePresent[index]
    }

    public func hasExtension(): Bool {
    return extensionFlagSet
    }

    public func intLength(): Int64 {
    return BigIntegers.intValueExact(length)
    }

}