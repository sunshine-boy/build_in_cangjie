// DVCSRequestInformationBuilder.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.DVCSRequestInformationBuilder
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::PolicyInformation
use bouncycastle::util::BigIntegers
use std::math

class DVCSRequestInformationBuilder {

    public func build(): DVCSRequestInformation {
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
    return DVCSRequestInformation.getInstance(new DERSequence(v))
    }

    public func setVersion(version: Int64) {
    if (initialInfo != null)        {
            throw new IllegalStateException("cannot change version in existing DVCSRequestInformation") {
    }
    this.version = version
    }

    public func setNonce(nonce: BigInt) {
    // RFC 3029, 9.1: The DVCS MAY modify the fields
    // 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure
    // RFC 3029, 9.1: The only modification
    // allowed to a 'nonce' is the inclusion of a new field if it was not
    // present, or to concatenate other data to the end (right) of an
    // existing value.
    e fieldstructureification was nott) of ang value.        if (initialInfo != null)        {
            if (initialInfo.getNonce() == null)
            {
                this.nonce = nonce;
            }
            else
            {
                byte[] initialBytes = initialInfo.getNonce().toByteArray();
                byte[] newBytes = BigIntegers.asUnsignedByteArray(nonce);
                byte[] nonceBytes = new byte[initialBytes.size + newBytes.size];

                Array::copyOf(initialBytes,  initialBytes.size);
                Array::copyOf(newBytes,  newBytes.size);

                this.nonce = BigInt(nonceBytes);
            }
        }
    this.nonce = nonce
    }

    public func setRequestTime(requestTime: DVCSTime) {
    if (initialInfo != null)        {
            throw new IllegalStateException("cannot change request time in existing DVCSRequestInformation") {
    }
    this.requestTime = requestTime
    }

    public func setRequester(requester: GeneralName) {
    this.setRequester(new GeneralNames(requester))
    }

    public func setRequestPolicy(requestPolicy: PolicyInformation) {
    if (initialInfo != null)        {
            throw new IllegalStateException("cannot change request policy in existing DVCSRequestInformation") {
    }
    this.requestPolicy = requestPolicy
    }

    public func setDVCS(dvcs: GeneralName) {
    this.setDVCS(new GeneralNames(dvcs))
    }

    public func setDataLocations(dataLocation: GeneralName) {
    this.setDataLocations(new GeneralNames(dataLocation))
    }

    public func setExtensions(extensions: Extensions) {
    if (initialInfo != null)        {
            throw new IllegalStateException("cannot change extensions in existing DVCSRequestInformation") {
    }
    this.extensions = extensions
    }

}