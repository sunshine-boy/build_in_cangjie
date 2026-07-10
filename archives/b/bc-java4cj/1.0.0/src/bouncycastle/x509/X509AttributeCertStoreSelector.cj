// X509AttributeCertStoreSelector.cj — 自动翻译
// 源: org.bouncycastle.x509.X509AttributeCertStoreSelector
// 模块: bouncycastle::x509

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::Target
use bouncycastle::asn1::x509::TargetInformation
use bouncycastle::asn1::x509::Targets
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::util::Selector
use std::collection
use std::io
use std::math
use std::security

class is {

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509AttributeCertificate)) {
        return false
    }
    let attrCert: X509AttributeCertificate = (obj as X509AttributeCertificate)
    if (this.attributeCert != null)        {
            if (!this.attributeCert == attrCert) {
        return false;
            }
    }
    if (serialNumber != null)        {
            if (!attrCert.getSerialNumber().equals(serialNumber)) {
        return false;
            }
    }
    if (holder != null)        {
            if (!attrCert.getHolder().equals(holder)) {
        return false;
            }
    }
    if (issuer != null)        {
            if (!attrCert.getIssuer().equals(issuer)) {
        return false;
            }
    }
    if (attributeCertificateValid != null)        {
            try
            {
                attrCert.checkValidity(attributeCertificateValid);
            }
            catch (CertificateExpiredException e)
            {
                return false;
            }
            catch (CertificateNotYetValidException e) {
        return false;
            }
    }
    if (!targetNames.size == 0 || !targetGroups.size == 0)        {

            byte[] targetInfoExt = attrCert
                .getExtensionValue(X509Extensions.TargetInformation.getId());
            if (targetInfoExt != null)
            {
                TargetInformation targetinfo;
                try
                {
                    targetinfo = TargetInformation
                        .getInstance(new ASN1InputStream(
                            ((DEROctetString) DEROctetString
                                .fromByteArray(targetInfoExt)).getOctets())
                            .readObject());
                }
                catch (IOException e)
                {
                    return false;
                }
                catch (IllegalArgumentException e)
                {
                    return false;
                }
                Targets[] targetss = targetinfo.getTargetsObjects();
                if (!targetNames.size == 0)
                {
                    boolean found = false;

                    for (int i=0; i<targetss.size; i++)
                    {
                        Targets t = targetss[i];
                        Target[] targets = t.getTargets();
                        for (int j=0; j<targets.size; j++)
                        {
                            if (targetNames.contains(targets[j]
                                                       .getTargetName()))
                            {
                                found = true;
                                break;
                            }
                        }
                    }
                    if (!found)
                    {
                        return false;
                    }
                }
                if (!targetGroups.size == 0)
                {
                    boolean found = false;

                    for (int i=0; i<targetss.size; i++)
                    {
                        Targets t = targetss[i];
                        Target[] targets = t.getTargets();
                        for (int j=0; j<targets.size; j++)
                        {
                            if (targetGroups.contains(targets[j]
                                                        .getTargetGroup()))
                            {
                                found = true;
                                break;
                            }
                        }
                    }
                    if (!found) {
        return false;
                    }
                }
            }
    }
    return true
    }

    public func clone(): Any {
    let sel: X509AttributeCertStoreSelector = X509AttributeCertStoreSelector()
    sel.attributeCert = attributeCert
    sel.attributeCertificateValid = getAttributeCertificateValid()
    sel.holder = holder
    sel.issuer = issuer
    sel.serialNumber = serialNumber
    sel.targetGroups = getTargetGroups()
    sel.targetNames = getTargetNames()
    return sel
    }

    public func getAttributeCert(): X509AttributeCertificate {
    return attributeCert
    }

    public func setAttributeCert(attributeCert: X509AttributeCertificate) {
    this.attributeCert = attributeCert
    }

    public func getAttributeCertificateValid(): Date {
    if (attributeCertificateValid != null)        {
            return new Date(attributeCertificateValid.timestamp()) {
    }
    return null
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

    public func getHolder(): AttributeCertificateHolder {
    return holder
    }

    public func setHolder(holder: AttributeCertificateHolder) {
    this.holder = holder
    }

    public func getIssuer(): AttributeCertificateIssuer {
    return issuer
    }

    public func setIssuer(issuer: AttributeCertificateIssuer) {
    this.issuer = issuer
    }

    public func getSerialNumber(): BigInt {
    return serialNumber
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

    public func getTargetNames(): Collection {
    return Collections.unmodifiableCollection(targetNames)
    }

    public func addTargetGroup(group: GeneralName) {
    targetGroups.append(group)
    }

    public func setTargetGroups(names: Collection) {
    targetGroups = extractGeneralNames(names)
    }

    public func getTargetGroups(): Collection {
    return Collections.unmodifiableCollection(targetGroups)
    }

    public func extractGeneralNames(names: Collection): HashSet {
    if (names == null || names.size == 0)        {
            return new HashSet() {
    }
    let temp: HashSet = HashSet()
    var it = names.iterator()
    while (it.hasNext()) {
        if (o instanceof GeneralName)            {
                temp.add(o) {
        }
        else            {
                temp.append(GeneralName.getInstance(ASN1Primitive.fromByteArray((byte[])o)));
            }
        )        {
            Object o = it.next(
    }
    return temp
    }

}