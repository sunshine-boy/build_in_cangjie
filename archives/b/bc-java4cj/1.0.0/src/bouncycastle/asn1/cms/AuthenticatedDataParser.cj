// AuthenticatedDataParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.AuthenticatedDataParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1TaggedObjectParser
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::io

class AuthenticatedDataParser {

    public func getVersion(): ASN1Integer {
    return version
    }

    public func getOriginatorInfo(): OriginatorInfo {
    originatorInfoCalled = true
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject instanceof ASN1TaggedObjectParser)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)nextObject;
            if (o.hasContextTag(0))
            {
                ASN1SequenceParser originatorInfo = (ASN1SequenceParser)o.parseBaseUniversal(false, BERTags.SEQUENCE);
                nextObject = null;
                return OriginatorInfo.getInstance(originatorInfo.getLoadedObject()) {
        ;
            }
    }
    return null
    }

    public func getRecipientInfos(): ASN1SetParser {
    if (!originatorInfoCalled)        {
            getOriginatorInfo() {
    }
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    let recipientInfos: ASN1SetParser = (nextObject as ASN1SetParser)
    nextObject = null
    return recipientInfos
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject != null)        {
            ASN1SequenceParser o = (ASN1SequenceParser)nextObject;
            nextObject = null;
            return AlgorithmIdentifier.getInstance(o.toASN1Primitive()) {
    }
    return null
    }

    public func getDigestAlgorithm(): AlgorithmIdentifier {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject instanceof ASN1TaggedObjectParser)        {
            AlgorithmIdentifier obj = AlgorithmIdentifier.getInstance((ASN1TaggedObject)nextObject.toASN1Primitive(), false) {
        ;
            nextObject = null;
            return obj
    }
    return null
    }

    public func getEncapsulatedContentInfo(): ContentInfoParser {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject != null)        {
            ASN1SequenceParser o = (ASN1SequenceParser)nextObject;
            nextObject = null;
            return new ContentInfoParser(o) {
    }
    return null
    }

    public func getAuthAttrs(): ASN1SetParser {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject instanceof ASN1TaggedObjectParser)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)nextObject;
            nextObject = null;
            return (ASN1SetParser)ASN1Util.parseContextBaseUniversal(o, 2, false, BERTags.SET_OF) {
    }
    return null
    }

    public func getMac(): ASN1OctetString {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    let o: ASN1Encodable = nextObject
    nextObject = null
    return ASN1OctetString.getInstance(o.toASN1Primitive())
    }

    public func getUnauthAttrs(): ASN1SetParser {
    if (nextObject == null)        {
            nextObject = seq.readObject() {
    }
    if (nextObject != null)        {
            ASN1TaggedObject o = (ASN1TaggedObject)nextObject;
            nextObject = null;
            return (ASN1SetParser)ASN1Util.parseContextBaseUniversal(o, 3, false, BERTags.SET_OF) {
    }
    return null
    }

}