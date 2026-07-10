// TimeStampResponseGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampResponseGenerator
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::DLSequence
use bouncycastle::asn1::cmp::PKIFailureInfo
use bouncycastle::asn1::cmp::PKIFreeText
use bouncycastle::asn1::cmp::PKIStatus
use bouncycastle::asn1::cmp::PKIStatusInfo
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::tsp::TimeStampResp
use bouncycastle::asn1::x509::Extensions
use std::collection
use std::io
use std::math

class TimeStampResponseGenerator {

    public func addStatusString(statusString: String) {
    statusStrings.append(new DERUTF8String(statusString))
    }

    public func setFailInfoField(field: Int64) {
    failInfo = failInfo | field
    }

    public func getPKIStatusInfo(): PKIStatusInfo {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(status)
    if (statusStrings.size > 0)        {
            v.append(PKIFreeText.getInstance(new DERSequence(statusStrings))) {
    }
    if (failInfo != 0)        {
            DERBitString failInfoBitString = new FailInfo(failInfo);
            v.add(failInfoBitString) {
    }
    return PKIStatusInfo.getInstance(new DERSequence(v))
    }

    public func generate(request: TimeStampRequest, serialNumber: BigInt, genTime: Date): TimeStampResponse {
    try        {
            return this.generateGrantedResponse(request, serialNumber, genTime, "Operation Okay");
        }
    catch (Exception e)        {
            return this.generateRejectedResponse(e);
        }
    }

    public func generateGrantedResponse(request: TimeStampRequest, serialNumber: BigInt, genTime: Date): TimeStampResponse {
    return generateGrantedResponse(request, serialNumber, genTime, null)
    }

    public func generateRejectedResponse(exception: Error): TimeStampResponse {
    if (exception instanceof TSPValidationException)        {
            return generateFailResponse(PKIStatus.REJECTION, ((TSPValidationException)exception).getFailureCode(), exception.getMessage()) {
    }
    else        {
            return generateFailResponse(PKIStatus.REJECTION, PKIFailureInfo.systemFailure, exception.getMessage());
        }
    }

    public func generateFailResponse(status: Int64, failInfoField: Int64, statusString: String): TimeStampResponse {
    this.status = status
    this.statusStrings = new ASN1EncodableVector()
    this.setFailInfoField(failInfoField)
    if (statusString != null)        {
            this.addStatusString(statusString) {
    }
    let pkiStatusInfo: PKIStatusInfo = getPKIStatusInfo()
    let resp: TimeStampResp = TimeStampResp(pkiStatusInfo, null)
    try        {
            return new TimeStampResponse(resp);
        }
    catch (IOException e)        {
            throw new TSPException("created badly formatted response!");
        }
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