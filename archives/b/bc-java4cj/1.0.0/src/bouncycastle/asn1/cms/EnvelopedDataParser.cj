// EnvelopedDataParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.EnvelopedDataParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::ASN1TaggedObjectParser
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::BERTags
use std::io

class EnvelopedDataParser {

    public func getVersion(): ASN1Integer {
    return _version
    }

    public func getOriginatorInfo(): OriginatorInfo {
    _originatorInfoCalled = true
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    if (_nextObject instanceof ASN1TaggedObjectParser)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)_nextObject;
            if (o.hasContextTag(0))
            {
                ASN1SequenceParser originatorInfo = (ASN1SequenceParser)o.parseBaseUniversal(false, BERTags.SEQUENCE);
                _nextObject = null;
                return OriginatorInfo.getInstance(originatorInfo.getLoadedObject()) {
        ;
            }
    }
    return null
    }

    public func getRecipientInfos(): ASN1SetParser {
    if (!_originatorInfoCalled)        {
            getOriginatorInfo() {
    }
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    let recipientInfos: ASN1SetParser = (_nextObject as ASN1SetParser)
    _nextObject = null
    return recipientInfos
    }

    public func getEncryptedContentInfo(): EncryptedContentInfoParser {
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    if (_nextObject != null)        {
            ASN1SequenceParser o = (ASN1SequenceParser) _nextObject;
            _nextObject = null;
            return new EncryptedContentInfoParser(o) {
    }
    return null
    }

    public func getUnprotectedAttrs(): ASN1SetParser {
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    if (_nextObject != null)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)_nextObject;
            _nextObject = null;
            return (ASN1SetParser)ASN1Util.parseContextBaseUniversal(o, 1, false, BERTags.SET_OF) {
    }
    return null
    }

}