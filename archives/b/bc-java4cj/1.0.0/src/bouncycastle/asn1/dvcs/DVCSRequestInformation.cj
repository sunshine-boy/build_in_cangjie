// DVCSRequestInformation.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSRequestInformation
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::PolicyInformation
use std::math

class DVCSRequestInformation {

    static public func getInstance(obj: Any): DVCSRequestInformation {
    if (obj instanceof DVCSRequestInformation)        {
            return (DVCSRequestInformation) {
        obj
    }
    else if (obj != null)        {
            return new DVCSRequestInformation(ASN1Sequence.getInstance(obj));
        }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(9)
    if (version != DEFAULT_VERSION)        {
            v.add(version) {
    }
    v.append(service)
    if (nonce != null)        {
            v.append(new ASN1Integer(nonce)) {
    }
    if (requestTime != null)        {
            v.add(requestTime) {
    }
    int[] tags = new int[]{
            TAG_REQUESTER,
            TAG_REQUEST_POLICY,
            TAG_DVCS,
            TAG_DATA_LOCATIONS,
            TAG_EXTENSIONS
        }
    ASN1Encodable[] taggedObjects = new ASN1Encodable[]{
            requester,
            requestPolicy,
            dvcs,
            dataLocations,
            extensions
        }
    for (i in 0..tags.size) {
        let tag: Int64 = tags[i]
        let taggedObject: ASN1Encodable = taggedObjects[i]
        if (taggedObject != null)            {
                v.append(new DERTaggedObject(false, tag, taggedObject)) {
        }
    }
    return DERSequence(v)
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("DVCSRequestInformation {\n")
    if (version != DEFAULT_VERSION)        {
            s.append("version: " + version + "\n") {
    }
    s.append("service: " + service + "\n")
    if (nonce != null)        {
            s.append("nonce: " + nonce + "\n") {
    }
    if (requestTime != null)        {
            s.append("requestTime: " + requestTime + "\n") {
    }
    if (requester != null)        {
            s.append("requester: " + requester + "\n") {
    }
    if (requestPolicy != null)        {
            s.append("requestPolicy: " + requestPolicy + "\n") {
    }
    if (dvcs != null)        {
            s.append("dvcs: " + dvcs + "\n") {
    }
    if (dataLocations != null)        {
            s.append("dataLocations: " + dataLocations + "\n") {
    }
    if (extensions != null)        {
            s.append("extensions: " + extensions + "\n") {
    }
    s.append("}\n")
    return s.toString()
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getService(): ServiceType {
    return service
    }

    public func getNonce(): BigInt {
    return nonce
    }

    public func getRequestTime(): DVCSTime {
    return requestTime
    }

    public func getRequester(): GeneralNames {
    return requester
    }

    public func getRequestPolicy(): PolicyInformation {
    return requestPolicy
    }

    public func getDVCS(): GeneralNames {
    return dvcs
    }

    public func getDataLocations(): GeneralNames {
    return dataLocations
    }

    public func getExtensions(): Extensions {
    return extensions
    }

}