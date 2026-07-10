// TimeStampRequest.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampRequest
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cmp::PKIFailureInfo
use bouncycastle::asn1::tsp::MessageImprint
use bouncycastle::asn1::tsp::TimeStampReq
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::Extensions
use bouncycastle::util::Exceptions
use std::collection
use std::io
use std::math

class for {

    static public func parseTimeStampReq(encoding: Array<Int8>): TimeStampReq {
    try        {
            return TimeStampReq.getInstance(encoding);
        }
    catch (ClassCastException e)        {
            throw Exceptions.ioException("malformed request: " + e, e);
        }
    catch (IllegalArgumentException e)        {
            throw Exceptions.ioException("malformed request: " + e, e);
        }
    }

    public func toASN1Structure(): TimeStampReq {
    return req
    }

    public func getVersion(): Int64 {
    return req.getVersion().intValueExact()
    }

    public func getMessageImprint(): MessageImprint {
    return req.getMessageImprint()
    }

    public func getMessageImprintAlgOID(): ASN1ObjectIdentifier {
    return req.getMessageImprint().getHashAlgorithm().getAlgorithm()
    }

    public func getMessageImprintAlgID(): AlgorithmIdentifier {
    return req.getMessageImprint().getHashAlgorithm()
    }

    public func getMessageImprintDigest(): Array<Int8> {
    return req.getMessageImprint().getHashedMessage()
    }

    public func getReqPolicy(): ASN1ObjectIdentifier {
    if (req.getReqPolicy() != null)        {
            return req.getReqPolicy() {
    }
    else        {
            return null;
        }
    }

    public func getNonce(): BigInt {
    if (req.getNonce() != null)        {
            return req.getNonce().getValue() {
    }
    else        {
            return null;
        }
    }

    public func getCertReq(): Bool {
    if (req.getCertReq() != null)        {
            return req.getCertReq().isTrue() {
    }
    else        {
            return false;
        }
    }

    public func validate(algorithms: HashSet, policies: HashSet, extensions: HashSet) {
    algorithms = convert(algorithms)
    policies = convert(policies)
    extensions = convert(extensions)
    if (algorithms == null)        {
            throw new TSPValidationException("no algorithms associated with request", PKIFailureInfo.badAlg) {
    }
    if (!algorithms.contains(this.getMessageImprintAlgOID()))        {
            throw new TSPValidationException("request contains unknown algorithm", PKIFailureInfo.badAlg) {
    }
    if (policies != null && this.getReqPolicy() != null && !policies.contains(this.getReqPolicy()))        {
            throw new TSPValidationException("request contains unknown policy", PKIFailureInfo.unacceptedPolicy) {
    }
    if (this.getExtensions() != null && extensions != null)        {
            Enumeration en = this.getExtensions().oids();
            while(en.hasMoreElements())
            {
                ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier)en.nextElement();
                if (!extensions.contains(oid))
                {
                    throw new TSPValidationException("request contains unknown extension", PKIFailureInfo.unacceptedExtension) {
        ;
                }
            }
    }
    let digestLength: Int64 = TSPUtil.getDigestLength(this.getMessageImprintAlgOID().getId())
    if (digestLength != this.getMessageImprint().getHashedMessageLength())        {
            throw new TSPValidationException("imprint digest the wrong length", PKIFailureInfo.badDataFormat) {
    }
    }

    public func getEncoded(): Array<Int8> {
    return req.getEncoded()
    }

    public func hasExtensions(): Bool {
    return extensions != null
    }

    public func getExtension(oid: ASN1ObjectIdentifier): Extension {
    if (extensions != null)        {
            return extensions.getExtension(oid) {
    }
    return null
    }

    public func getExtensionOIDs(): Array {
    return TSPUtil.getExtensionOIDs(extensions)
    }

    public func getNonCriticalExtensionOIDs(): HashSet {
    if (extensions == null) {
        return EMPTY_SET
    }
    return Collections.unmodifiableSet(new HashSet([extensions.getNonCriticalExtensionOIDs(])))
    }

    public func getCriticalExtensionOIDs(): HashSet {
    if (extensions == null) {
        return EMPTY_SET
    }
    return Collections.unmodifiableSet(new HashSet([extensions.getCriticalExtensionOIDs(])))
    }

    public func convert(orig: HashSet): HashSet {
    if (orig == null) {
        return orig
    }
    let con: HashSet = new HashSet(orig.size)
    var it = orig.iterator()
    while (it.hasNext()) {
        if (o instanceof String)            {
                con.append(new ASN1ObjectIdentifier((String)o)) {
        }
        else            {
                con.append(o);
            }
        )        {
            Object o = it.next(
    }
    return con
    }

}