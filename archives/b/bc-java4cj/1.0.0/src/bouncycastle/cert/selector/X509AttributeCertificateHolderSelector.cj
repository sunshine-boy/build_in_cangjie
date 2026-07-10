// X509AttributeCertificateHolderSelector.cj — 自动翻译
// 源: org.bouncycastle.cert.selector.X509AttributeCertificateHolderSelector
// 模块: bouncycastle::cert::selector

use bouncycastle::asn1::x509::Extension
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::Target
use bouncycastle::asn1::x509::TargetInformation
use bouncycastle::asn1::x509::Targets
use bouncycastle::cert::AttributeCertificateHolder
use bouncycastle::cert::AttributeCertificateIssuer
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::util::Selector
use std::collection
use std::math

class is {

    public func match(obj: Any): Bool {
    if (!(obj instanceof X509AttributeCertificateHolder)) {
        return false
    }
    let attrCert: X509AttributeCertificateHolder = (obj as X509AttributeCertificateHolder)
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
            if (!attrCert.isValidOn(attributeCertificateValid)) {
        return false;
            }
    }
    if (!targetNames.size == 0 || !targetGroups.size == 0)        {
            Extension targetInfoExt = attrCert.getExtension(Extension.targetInformation);
            if (targetInfoExt != null)
            {
                TargetInformation targetinfo;
                try
                {
                    targetinfo = TargetInformation.getInstance(targetInfoExt.getParsedValue());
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
                            if (targetNames.contains(GeneralName.getInstance(targets[j]
                                                       .getTargetName())))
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
                            if (targetGroups.contains(GeneralName.getInstance(targets[j]
                                                        .getTargetGroup())))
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
    let sel: X509AttributeCertificateHolderSelector = X509AttributeCertificateHolderSelector(holder, issuer, serialNumber, attributeCertificateValid, attributeCert, targetNames, targetGroups)
    return sel
    }

    public func getAttributeCert(): X509AttributeCertificateHolder {
    return attributeCert
    }

    public func getAttributeCertificateValid(): Date {
    if (attributeCertificateValid != null)        {
            return new Date(attributeCertificateValid.timestamp()) {
    }
    return null
    }

    public func getHolder(): AttributeCertificateHolder {
    return holder
    }

    public func getIssuer(): AttributeCertificateIssuer {
    return issuer
    }

    public func getSerialNumber(): BigInt {
    return serialNumber
    }

    public func getTargetNames(): Collection {
    return targetNames
    }

    public func getTargetGroups(): Collection {
    return targetGroups
    }

}