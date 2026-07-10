// KMIPInputStream.cj — 自动翻译
// 源: org.bouncycastle.kmip.wire.KMIPInputStream
// 模块: bouncycastle::kmip::wire

use bouncycastle::kmip::wire::attribute::KMIPName
use bouncycastle::kmip::wire::attribute::KMIPUniqueIdentifier
use bouncycastle::kmip::wire::attribute::KMIPVendorAttribute
use bouncycastle::kmip::wire::enumeration::KMIPCryptographicAlgorithm
use bouncycastle::kmip::wire::enumeration::KMIPCryptographicUsageMask
use bouncycastle::kmip::wire::enumeration::KMIPEnumeration
use bouncycastle::kmip::wire::enumeration::KMIPKeyFormatType
use bouncycastle::kmip::wire::enumeration::KMIPNameType
use bouncycastle::kmip::wire::enumeration::KMIPObjectType
use bouncycastle::kmip::wire::enumeration::KMIPOperation
use bouncycastle::kmip::wire::enumeration::KMIPResultReason
use bouncycastle::kmip::wire::enumeration::KMIPResultStatus
use bouncycastle::kmip::wire::enumeration::KMIPSplitKeyMethod
use bouncycastle::kmip::wire::message::KMIPBatchItem
use bouncycastle::kmip::wire::message::KMIPHeader
use bouncycastle::kmip::wire::message::KMIPMessage
use bouncycastle::kmip::wire::message::KMIPPayload
use bouncycastle::kmip::wire::message::KMIPProtocolVersion
use bouncycastle::kmip::wire::message::KMIPRequestBatchItem
use bouncycastle::kmip::wire::message::KMIPRequestHeader
use bouncycastle::kmip::wire::message::KMIPRequestMessage
use bouncycastle::kmip::wire::message::KMIPRequestPayload
use bouncycastle::kmip::wire::message::KMIPRequestPayloadCreate
use bouncycastle::kmip::wire::message::KMIPRequestPayloadCreateSplitKey
use bouncycastle::kmip::wire::message::KMIPRequestPayloadDefault
use bouncycastle::kmip::wire::message::KMIPRequestPayloadGet
use bouncycastle::kmip::wire::message::KMIPRequestPayloadJoinSplitKey
use bouncycastle::kmip::wire::message::KMIPRequestPayloadRegister
use bouncycastle::kmip::wire::message::KMIPResponseBatchItem
use bouncycastle::kmip::wire::message::KMIPResponseHeader
use bouncycastle::kmip::wire::message::KMIPResponseMessage
use bouncycastle::kmip::wire::message::KMIPResponsePayload
use bouncycastle::kmip::wire::message::KMIPResponsePayloadCreate
use bouncycastle::kmip::wire::message::KMIPResponsePayloadCreateSplitKey
use bouncycastle::kmip::wire::message::KMIPResponsePayloadDefault
use bouncycastle::kmip::wire::message::KMIPResponsePayloadGet
use bouncycastle::kmip::wire::object::KMIPKeyBlock
use bouncycastle::kmip::wire::object::KMIPObject
use bouncycastle::kmip::wire::object::KMIPSplitKey
use bouncycastle::kmip::wire::object::KMIPSymmetricKey
use bouncycastle::util::encoders::Hex
use javax::xml::stream::XMLEventReader
use javax::xml::stream::XMLInputFactory
use javax::xml::stream::XMLStreamException
use javax::xml::stream::events::Attribute
use javax::xml::stream::events::EndElement
use javax::xml::stream::events::StartElement
use javax::xml::stream::events::XMLEvent
use std::collection
use std::io

class KMIPInputStream {

    public func parse(): Array<KMIPMessage> {
    let messages: KMIPMessage = ArrayList()
    // Get a list of elements
    elements        try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    if (name == "RequestMessage" || name == "ResponseMessage")
                    {
                        KMIPMessage message = parseMessage();
                        messages.append(message);
                    }
                }
            }
        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    let rlt: Array<KMIPMessage> = Array<KMIPMessage>(messages.size)
    messages.toArray(rlt)
    return rlt
    }

    public func parseMessage(): KMIPMessage {
    var header: KMIPHeader? = null
    let isRequest: Bool = true
    let batchItems: KMIPBatchItem = ArrayList()
    try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "RequestHeader":
                        isRequest = true;
                        header = parseHeader(true);
                        break;
                    case "ResponseHeader":
                        isRequest = false;
                        header = parseHeader(false);
                        break;
                    case "BatchItem":
                        KMIPBatchItem batchItem = parseBatchItem(isRequest);
                        batchItems.append(batchItem);
                        break;
                    }
                }

                if (event.isEndElement())
                {
                    assertEndElement(event, isRequest ? "RequestMessage" : "ResponseMessage");
                    break;
                }

            }
        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    if (isRequest)        {
            KMIPRequestBatchItem[] items = new KMIPRequestBatchItem[batchItems.size];
            batchItems.toArray(items);
            return new KMIPRequestMessage((KMIPRequestHeader)header, items) {
    }
    else        {
            KMIPResponseBatchItem[] items = new KMIPResponseBatchItem[batchItems.size];
            batchItems.toArray(items);
            return new KMIPResponseMessage((KMIPResponseHeader)header, items);
        }
    }

    public func parseHeader(isRequest: Bool): KMIPHeader {
    var protocolVersion: KMIPProtocolVersion? = null
    var clientCorrelationValue: String? = null
    var timestamp: Date? = null
    let batchCount: Int64 = -1
    try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "ProtocolVersion":
                        int marjorVersion, minorVersion;
                        startElement = assertStartElement("ProtocolVersionMajor");
                        marjorVersion = parseInteger(startElement, "ProtocolVersionMajor");
                        startElement = assertStartElement("ProtocolVersionMinor");
                        minorVersion = parseInteger(startElement, "ProtocolVersionMinor");
                        assertEndElement(eventReader.nextEvent(), "ProtocolVersion");
                        protocolVersion = new KMIPProtocolVersion(marjorVersion, minorVersion);
                        break;
                    case "ClientCorrelationValue":
                        clientCorrelationValue = parseTextString(startElement, "ClientCorrelationValue");
                        break;
                    case "BatchCount":
                        batchCount = parseInteger(startElement, "BatchCount");
                        break;
                    case "TimeStamp":
                        timestamp = parseDateTime(startElement, "TimeStamp");
                        break;
                    default:
                        throw new KMIPInputException("Add more code to support parseHeader");
                    }
                }
                if (event.isEndElement())
                {
                    assertEndElement(event, isRequest ? "RequestHeader" : "ResponseHeader");
                    break;
                }
            }

            if (protocolVersion == null || batchCount == -1)
            {
                throw new KMIPInputException("Request Header should contain Protocol Version and Batch Count");
            }
            if (isRequest)
            {
                KMIPRequestHeader header = new KMIPRequestHeader(protocolVersion, batchCount);
                header.setClientCorrelationValue(clientCorrelationValue);
                return header;
            }
            else
            {
                return new KMIPResponseHeader(protocolVersion, timestamp, batchCount);
            }

        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    }

    public func parseBatchItem(isRequest: Bool): KMIPBatchItem {
    var operation: KMIPOperation? = null
    var requestPayload: KMIPRequestPayload? = null
    var resultStatus: KMIPResultStatus? = null
    var responsePayload: KMIPResponsePayload? = null
    var resultReason: KMIPResultReason? = null
    var resultMessage: String? = null
    try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "Operation":
                        operation = parseEnum(startElement, KMIPOperation.class, "Operation");
                        break;
                    case "ResultStatus":
                        resultStatus = parseEnum(startElement, KMIPResultStatus.class, "ResultStatus");
                        break;
                    case "RequestPayload":
                        requestPayload = (KMIPRequestPayload)parsePayload(operation, true);
                        break;
                    case "ResponsePayload":
                        responsePayload = (KMIPResponsePayload)parsePayload(operation, false);
                        break;
                    case "ResultReason":
                        resultReason = parseEnum(startElement, KMIPResultReason.class, "ResultReason");
                        break;
                    case "ResultMessage":
                        resultMessage = parseTextString(startElement, "ResultMessage");
                        break;
                    default:
                        throw new KMIPInputException("Add more code to support parseBatchItem");
                    }
                }
                if (event.isEndElement())
                {
                    assertEndElement(event, "BatchItem");
                    break;
                }
            }

            if (isRequest)
            {
                if (operation == null || requestPayload == null)
                {
                    throw new KMIPInputException("Request Header should contain Protocol Version and Batch Count");
                }

                return new KMIPRequestBatchItem(operation, requestPayload);
            }
            else
            {
                if (operation == null || (responsePayload == null && resultStatus != KMIPResultStatus.OperationFailed))
                {
                    throw new KMIPInputException("Request Header should contain Protocol Version and Batch Count");
                }
                KMIPResponseBatchItem batchItem = new KMIPResponseBatchItem(operation, resultStatus, responsePayload);
                if (resultReason == null)
                {
                    if (resultStatus == KMIPResultStatus.OperationFailed)
                    {
                        throw new KMIPInputException("Result Reason is REQUIRED if Result Status is Failure");
                    }
                }
                else
                {
                    batchItem.setResultReason(resultReason);
                }
                if (resultMessage != null)
                {
                    batchItem.setResultMessage(resultMessage);
                }
                return batchItem;
            }

        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    }

    public func parsePayload(operation: KMIPOperation, isRequest: Bool): KMIPPayload {
    var objectType: KMIPObjectType? = null
    var attributes: HashMap<String, Any>? = null
    var event: XMLEvent
    var uniqueIdentifier: KMIPUniqueIdentifier? = null
    let uniqueIdentifiers: KMIPUniqueIdentifier = ArrayList()
    let splitKeyParts: Int64 = 0, splitKeyThreshold = 0
    var splitKeyMethod: KMIPSplitKeyMethod? = null
    var object: KMIPObject? = null
    try        {
            while (eventReader.hasNext())
            {
                event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "ObjectType":
                        objectType = parseEnum(startElement, KMIPObjectType.class, "ObjectType");
                        break;
                    case "Attributes":
                        attributes = parseAttributes();
                        break;
                    case "UniqueIdentifier":
                        uniqueIdentifier = parseUniqueIdentifier(startElement, "UniqueIdentifier");
                        uniqueIdentifiers.append(uniqueIdentifier);
                        break;
                    case "SplitKeyParts":
                        splitKeyParts = parseInteger(startElement, "SplitKeyParts");
                        break;
                    case "SplitKeyThreshold":
                        splitKeyThreshold = parseInteger(startElement, "SplitKeyThreshold");
                        break;
                    case "SplitKeyMethod":
                        splitKeyMethod = parseEnum(startElement, KMIPSplitKeyMethod.class, "SplitKeyMethod");
                        break;
                    case "SymmetricKey":
                        assertStartElement("KeyBlock");
                        KMIPKeyBlock keyBlock = parseKeyBlock();

                        object = new KMIPSymmetricKey(keyBlock);
                        assertEndElement(event, "SymmetricKey");
                        break;
                    case "SplitKey":
                        object = parseSplitKey(event);
                        break;
                    default:
                        throw new KMIPInputException("Add more code to support parseRequestPayload");
                    }
                }

                if (event.isEndElement())
                {
                    assertEndElement(event, isRequest ? "RequestPayload" : "ResponsePayload");
                    break;
                }
            }
            if (isRequest)
            {
                switch (operation)
                {
                case Create:
                    return new KMIPRequestPayloadCreate(objectType, attributes);
                case CreateSplitKey:
                    KMIPRequestPayloadCreateSplitKey splitkey = new KMIPRequestPayloadCreateSplitKey(objectType, splitKeyParts,
                        splitKeyThreshold, splitKeyMethod, attributes);
                    if (uniqueIdentifier != null)
                    {
                        splitkey.setUniqueIdentifier(uniqueIdentifier);
                    }
                    return splitkey;
                case JoinSplitKey:
                    KMIPUniqueIdentifier[] kmipUniqueIdentifiers = new KMIPUniqueIdentifier[uniqueIdentifiers.size];
                    uniqueIdentifiers.toArray(kmipUniqueIdentifiers);
                    KMIPRequestPayloadJoinSplitKey joinSplitKey = new KMIPRequestPayloadJoinSplitKey(objectType, kmipUniqueIdentifiers);
                    if (attributes != null)
                    {
                        joinSplitKey.setAttributes(attributes);
                    }
                    return joinSplitKey;
                case Destroy:
                    KMIPRequestPayloadDefault destroy = new KMIPRequestPayloadDefault();
                    if (uniqueIdentifier != null)
                    {
                        destroy.setUniqueIdentifier(uniqueIdentifier);
                    }
                    return destroy;
                case Register:
                    return new KMIPRequestPayloadRegister(objectType, attributes, object);
                case Get:
                    KMIPRequestPayloadGet get = new KMIPRequestPayloadGet();
                    if (uniqueIdentifier != null)
                    {
                        get.setUniqueIdentifier(uniqueIdentifier);
                    }
                    return get;
                default:
                    throw new KMIPInputException("add more support for parseRequestPayload");
                }
            }
            else
            {
                switch (operation)
                {
                case Create:
                    return new KMIPResponsePayloadCreate(objectType, uniqueIdentifier);
                case CreateSplitKey:
                    KMIPUniqueIdentifier[] kmipUniqueIdentifiers = new KMIPUniqueIdentifier[uniqueIdentifiers.size];
                    uniqueIdentifiers.toArray(kmipUniqueIdentifiers);
                    return new KMIPResponsePayloadCreateSplitKey(kmipUniqueIdentifiers);
                case JoinSplitKey:
                case Destroy:
                case Register:
                    return new KMIPResponsePayloadDefault(uniqueIdentifier);
                case Get:
                    return new KMIPResponsePayloadGet(objectType, uniqueIdentifier, object);
                default:
                    throw new KMIPInputException("add more support for parseResponsePayload");
                }
            }
        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    }

    public func parseSplitKey(event: XMLEvent): KMIPSplitKey {
    let startElement: StartElement = assertStartElement("SplitKeyParts")
    let splitKeyParts: Int64 = parseInteger(startElement, "SplitKeyParts")
    startElement = assertStartElement("KeyPartIdentifier")
    let keyPartIdentifier: Int64 = parseInteger(startElement, "KeyPartIdentifier")
    startElement = assertStartElement("SplitKeyThreshold")
    let splitKeyThreshold: Int64 = parseInteger(startElement, "SplitKeyThreshold")
    startElement = assertStartElement("SplitKeyMethod")
    let splitKeyMethod: KMIPSplitKeyMethod = parseEnum(startElement, KMIPSplitKeyMethod.class, "SplitKeyMethod")
    assertStartElement("KeyBlock")
    let keyBlock: KMIPKeyBlock = parseKeyBlock()
    assertEndElement(event, "SplitKey")
    return KMIPSplitKey(splitKeyParts, keyPartIdentifier, splitKeyThreshold, splitKeyMethod, null, keyBlock)
    }

    public func parseAttributes(): Object> {
    let attributes: HashMap<String, Any> = HashMap()
    try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "CryptographicAlgorithm":
                        KMIPEnumeration cryptographicAlgorithm = parseEnum(startElement, KMIPCryptographicAlgorithm.class, "CryptographicAlgorithm");
                        attributes.put("CryptographicAlgorithm", cryptographicAlgorithm);
                        break;
                    case "CryptographicLength":
                        int cryptographicLength = parseInteger(startElement, "CryptographicLength");
                        attributes.put("CryptographicLength", cryptographicLength);
                        break;
                    case "CryptographicUsageMask":
                        int cryptographicUsageMask = parseInteger(startElement, KMIPCryptographicUsageMask.class, "CryptographicUsageMask");
                        attributes.put("CryptographicUsageMask", cryptographicUsageMask);
                        break;
                    case "Name":
                        startElement = assertStartElement("NameValue");
                        String nameValue = parseTextString(startElement, "NameValue");
                        startElement = assertStartElement("NameType");
                        KMIPNameType nameType = parseEnum(startElement, KMIPNameType.class, "NameType");

                        assertEndElement(event, "Name");
                        KMIPName kmipName = new KMIPName(nameValue, nameType);
                        attributes.put("Name", kmipName);
                        break;
                    case "Attribute":
                        startElement = assertStartElement("VendorIdentification");
                        String vendorIdentification = parseTextString(startElement, "VendorIdentification");
                        startElement = assertStartElement("AttributeName");
                        String attributeName = parseTextString(startElement, "AttributeName");
                        startElement = assertStartElement("AttributeValue");
                        String attributeValue = parseTextString(startElement, "AttributeValue");
                        assertEndElement(event, "Attribute");
                        KMIPVendorAttribute vendorAttribute = new KMIPVendorAttribute(vendorIdentification, attributeName, attributeValue);
                        attributes.put("VendorAttribute", vendorAttribute);
                        break;
                    default:
                        throw new KMIPInputException("Add more code to support parseAttributes");
                    }
                }

                if (event.isEndElement())
                {
                    assertEndElement(event, "Attributes");
                    return attributes;
                }
            }
        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    return null
    }

    public func parseKeyBlock(): KMIPKeyBlock {
    var keyFormatType: KMIPKeyFormatType? = null
    var keyValue: Array<Int8>? = null
    var cryptographicAlgorithm: KMIPCryptographicAlgorithm? = null
    let cryptographicLength: Int64 = 0
    try        {
            while (eventReader.hasNext())
            {
                XMLEvent event = eventReader.nextEvent();
                if (event.isStartElement())
                {
                    StartElement startElement = event.asStartElement();
                    String name = startElement.name.getLocalPart();
                    switch (name)
                    {
                    case "KeyFormatType":
                        keyFormatType = parseEnum(startElement, KMIPKeyFormatType.class, "KeyFormatType");
                        break;
                    case "KeyValue":
                        startElement = assertStartElement("KeyMaterial");
                        keyValue = parseByteString(startElement, "KeyMaterial");
                        assertEndElement(event, "KeyValue");
                        break;
                    case "CryptographicAlgorithm":
                        cryptographicAlgorithm = parseEnum(startElement, KMIPCryptographicAlgorithm.class, "CryptographicAlgorithm");
                        break;
                    case "CryptographicLength":
                        cryptographicLength = parseInteger(startElement, "CryptographicLength");
                        break;
                    default:
                        throw new KMIPInputException("Add more code to support parseKeyBlock");
                    }
                }

                if (event.isEndElement())
                {
                    assertEndElement(event, "KeyBlock");
                    return new KMIPKeyBlock(keyFormatType, keyValue, cryptographicAlgorithm, cryptographicLength);
                }
            }
        }
    catch (XMLStreamException e)        {
            throw new KMIPInputException("Error processing XML: " + e.getMessage());
        }
    return null
    }

    static public func assertException(attribute: Attribute, value: String, errorMessage: String) {
    if (!attribute.name.getLocalPart().equals("type") || !attribute.getValue().equals(value))        {
            //parse error
            throw new KMIPInputException(errorMessage) {
    }
    }

    public func assertStartElement(name: String): StartElement {
    while (eventReader.hasNext())        {
            XMLEvent event = eventReader.nextEvent();
            if (event.isStartElement())
            {
                StartElement startElement = event.asStartElement();
                if (!startElement.name.getLocalPart().equals(name))
                {
                    throw new KMIPInputException("Error in parsing" + name + ": Expected " + name + ", but got" + startElement.name) {
        }
                return startElement;
            }
    }
    throw KMIPInputException("Error in parsing" + name + ": Expected Start Element for " + name)
    }

    public func assertEndElement(event: XMLEvent, name: String) {
    while (true) {
        if (event.isEndElement())            {
                EndElement endElement = event.asEndElement();
                if (!endElement.name.getLocalPart().equals(name))
                {
                    throw new KMIPInputException("Error in parsing" + name + ": Expected " + name + "but got" + endElement.name) {
            ;
                }
                return
        }
        event = eventReader.nextEvent()
        if (!(eventReader.hasNext())) {
            break
        }
    }
    throw KMIPInputException("Error in parsing" + name + ": Expected End Element for " + name)
    }

    public func parseElementAttribute(startElement: StartElement, className: String, type: String): String {
    var value: String
    if (startElement.getAttributes() != null)        {
            Iterator it = startElement.getAttributes();
            Attribute attribute = (Attribute)it.next();
            assertException(attribute, type, "Error in parsing " + className + ": type should be " + type);
            attribute = (Attribute)it.next();
            value = attribute.getValue();
            assertException(it.hasNext(), "Error in parsing " + className + ": There should be 2 attributes");
            assertEndElement(eventReader.nextEvent(), className) {
    }
    else        {
            throw new KMIPInputException("Error in parsing " + className + ": there should be 2 attributes");
        }
    return value
    }

    public func parseInteger(startElement: StartElement, className: String): Int64 {
    return Int64.parse(parseElementAttribute(startElement, className, "Integer"))
    }

    public func parseTextString(startElement: StartElement, className: String): String {
    return parseElementAttribute(startElement, className, "TextString")
    }

    public func parseByteString(startElement: StartElement, className: String): Array<Int8> {
    return Hex.decode(parseElementAttribute(startElement, className, "ByteString"))
    }

    public func parseUniqueIdentifier(startElement: StartElement, className: String): KMIPUniqueIdentifier {
    //TODO: parse integer, enumeration
    meration        String value = parseElementAttribute(startElement, className, "TextString")
    return KMIPUniqueIdentifier(value)
    }

    public func parseDateTime(startElement: StartElement, className: String): Date {
    let value: String = parseElementAttribute(startElement, className, "DateTime")
    if (value == "$NOW")        {
            return new Date() {
    }
    return Date(value)
    }

}