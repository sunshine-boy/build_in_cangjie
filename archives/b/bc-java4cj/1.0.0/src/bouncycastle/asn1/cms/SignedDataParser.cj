// SignedDataParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.cms.SignedDataParser
// 模块: bouncycastle::asn1::cms

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1SequenceParser
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::ASN1SetParser
use bouncycastle::asn1::ASN1TaggedObjectParser
use bouncycastle::asn1::BERTags
use std::io

class SignedDataParser {

    static public func getInstance(o: Any): SignedDataParser {
    if (o instanceof ASN1Sequence)        {
            return new SignedDataParser(((ASN1Sequence)o).parser()) {
    }
    if (o instanceof ASN1SequenceParser)        {
            return new SignedDataParser((ASN1SequenceParser)o) {
    }
    throw new IOException("unknown object encountered: " + o.type.getName())
    }

    public func getVersion(): ASN1Integer {
    return _version
    }

    public func getDigestAlgorithms(): ASN1SetParser {
    let o: Any = _seq.readObject()
    if (o instanceof ASN1Set)        {
            return ((ASN1Set)o).parser() {
    }
    return (o as ASN1SetParser)
    }

    public func getEncapContentInfo(): ContentInfoParser {
    return new ContentInfoParser((ASN1SequenceParser)_seq.readObject())
    }

    public func getCertificates(): ASN1SetParser {
    _certsCalled = true
    _nextObject = _seq.readObject()
    if (_nextObject instanceof ASN1TaggedObjectParser)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)_nextObject;
            if (o.hasContextTag(0))
            {
                ASN1SetParser certs = (ASN1SetParser)o.parseBaseUniversal(false, BERTags.SET_OF) {
        ;
                _nextObject = null;
                return certs;
            }
    }
    return null
    }

    public func getCrls(): ASN1SetParser {
    if (!_certsCalled)        {
            throw new IOException("getCerts() has not been called.") {
    }
    _crlsCalled = true
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    if (_nextObject instanceof ASN1TaggedObjectParser)        {
            ASN1TaggedObjectParser o = (ASN1TaggedObjectParser)_nextObject;
            if (o.hasContextTag(1))
            {
                ASN1SetParser crls = (ASN1SetParser)o.parseBaseUniversal(false, BERTags.SET_OF) {
        ;
                _nextObject = null;
                return crls;
            }
    }
    return null
    }

    public func getSignerInfos(): ASN1SetParser {
    if (!_certsCalled || !_crlsCalled)        {
            throw new IOException("getCerts() and/or getCrls() has not been called.") {
    }
    if (_nextObject == null)        {
            _nextObject = _seq.readObject() {
    }
    return (_nextObject as ASN1SetParser)
    }

}