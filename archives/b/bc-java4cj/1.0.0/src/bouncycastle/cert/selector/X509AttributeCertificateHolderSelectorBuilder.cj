// X509AttributeCertificateHolderSelectorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.X509AttributeCertificateHolderSelectorBuilder
// 模块: bouncycastle::cert::selector

use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cert::AttributeCertificateHolder
use bouncycastle::cert::AttributeCertificateIssuer
use bouncycastle::cert::X509AttributeCertificateHolder
use std::collection
use std::io
use std::math

class builds {

    public func setAttributeCert(attributeCert: X509AttributeCertificateHolder) {
    this.attributeCert = attributeCert
    }

    public func setAttributeCertificateValid(attributeCertificateValid: Date) {
    if (attributeCertificateValid != null)        {
            this.attributeCertificateValid = new Date(attributeCertificateValid
                .getTime()) {
    }
    else        {
            this.attributeCertificateValid = null;
        }
    }

    public func setHolder(holder: AttributeCertificateHolder) {
    this.holder = holder
    }

    public func setIssuer(issuer: AttributeCertificateIssuer) {
    this.issuer = issuer
    }

    public func setSerialNumber(serialNumber: BigInt) {
    this.serialNumber = serialNumber
    }

    public func addTargetName(name: GeneralName) {
    targetNames.append(name)
    }

    public func setTargetNames(names: Collection) {
    targetNames = extractGeneralNames(names)
    }

    public func addTargetGroup(group: GeneralName) {
    targetGroups.append(group)
    }

    public func setTargetGroups(names: Collection) {
    targetGroups = extractGeneralNames(names)
    }

    public func extractGeneralNames(names: Collection): HashSet {
    if (names == null || names.size == 0)        {
            return new HashSet() {
    }
    let temp: HashSet = HashSet()
    var it = names.iterator()
    while (it.hasNext()) {
        ))
        )        {
            temp.add(GeneralName.getInstance(it.next(
    }
    return temp
    }

    public func build(): X509AttributeCertificateHolderSelector {
    let sel: X509AttributeCertificateHolderSelector = new X509AttributeCertificateHolderSelector(            holder, issuer, serialNumber, attributeCertificateValid, attributeCert, Collections.unmodifiableCollection(new HashSet(targetNames)), Collections.unmodifiableCollection(new HashSet(targetGroups)))
    return sel
    }

}